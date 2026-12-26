extern alias aiworker;

namespace Magen.Tests.MegaSuites.Suite_Mega07_SecurityTamperShutdownAndSelfDefense;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Interception;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using ManifestValidator = aiworker::Magen.AI.Worker.MagenV34ManifestValidator;

/// <summary>
/// Suite Mega07 (M07-001..M07-120): Security, Anti-Tamper, Anti-Shutdown, Anti-Deletion &amp; Cryptographic Self-Defense.
/// 100% Linux-safe cross-platform unit tests covering TamperEvidentAuditChain, WatchdogArbiter,
/// MutualSupervisionPolicy, HeartbeatCodec, UninstallProtection, TrustClassifier, ProcessCorrelationTable,
/// SystemResourceGovernor, ResourceGovernor, AdmissionControl, DnsEd25519Verifier, MagenV34ManifestValidator,
/// Phase4Envelope, and LoopbackConfigApi.
/// </summary>
[Trait("Suite", "Mega07")]
public sealed class SecurityTamperAndSelfDefenseTests
{
    private static readonly byte[] TestAuditKeyA = Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray();
    private static readonly byte[] TestAuditKeyB = Enumerable.Range(101, 32).Select(static i => (byte)i).ToArray();

    private static byte[] IdentityProtect(byte[] data, DataProtectionScope _) => (byte[])data.Clone();

    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_m07_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 1: TamperEvidentAuditChain (M07-001..M07-015)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void M07_001_AuditChain_EmptyChain_VerifiesValid()
    {
        var chain = new TamperEvidentAuditChain(TestAuditKeyA);

        // Expected: Empty chain verifies Valid=true, Count=0, FailureReason=null in O(1) memory.
        var (valid, count, reason) = chain.VerifyChain();
        Assert.True(valid);
        Assert.Equal(0, count);
        Assert.Null(reason);
    }

    [Fact]
    public void M07_002_AuditChain_FirstAppend_UsesGenesisPrevHashAnd64HexHmac()
    {
        var chain = new TamperEvidentAuditChain(TestAuditKeyA);
        var entry = chain.Append("auth", "unlock", "admin session opened");

        // Expected: First entry has Seq=1, PrevHash=64 zeros, 64-char lowercase hex HMAC, and valid chain.
        Assert.Equal(1L, entry.Seq);
        Assert.Equal(new string('0', 64), entry.PrevHash);
        Assert.Equal(64, entry.HmacSha256.Length);
        Assert.True(chain.VerifyChain().Valid);
    }

    [Fact]
    public void M07_003_AuditChain_MultiEntry_LinksPrevHashToPriorHmac()
    {
        var chain = new TamperEvidentAuditChain(TestAuditKeyA);
        var entries = new List<TamperEvidentAuditChain.AuditEntry>();
        for (int i = 0; i < 10; i++)
            entries.Add(chain.Append("policy", $"change_{i}", $"intensity={50 + i}"));

        // Expected: Every entry[i].PrevHash equals entry[i-1].HmacSha256 and VerifyChain returns Valid=true, Count=10.
        for (int i = 1; i < entries.Count; i++)
            Assert.Equal(entries[i - 1].HmacSha256, entries[i].PrevHash);

        var (valid, count, reason) = chain.VerifyChain();
        Assert.True(valid);
        Assert.Equal(10, count);
        Assert.Null(reason);
    }

    [Fact]
    public void M07_004_AuditChain_PersistAndReload_WithSameKey_VerifiesValid()
    {
        var dir = CreateTempDir("audit_ok");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "setup", "password initialized");
            writer.Append("tamper", "check", "integrity ok");
            writer.Append("policy", "update", "tier=mehadrin");

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Reloaded chain preserves all 3 entries and VerifyChain returns Valid=true.
            var (valid, count, reason) = reader.VerifyChain();
            Assert.True(valid);
            Assert.Equal(3, count);
            Assert.Null(reason);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_005_AuditChain_ReloadWithWrongKey_DetectsHmacFailure()
    {
        var dir = CreateTempDir("audit_wrongkey");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "unlock", "ok");

            var wrongKeyReader = new TamperEvidentAuditChain(TestAuditKeyB, path);

            // Expected: Reloading with a different 32-byte HMAC key fails VerifyChain with Invalid HMAC.
            var (valid, count, reason) = wrongKeyReader.VerifyChain();
            Assert.False(valid);
            Assert.Equal(1, count);
            Assert.NotNull(reason);
            Assert.Contains("Invalid HMAC", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_006_AuditChain_TamperOneByteInDetail_Detected()
    {
        var dir = CreateTempDir("audit_detail");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "unlock", "allowed-user");
            writer.Append("policy", "set", "intensity=80");

            var text = File.ReadAllText(path, Encoding.UTF8).Replace("intensity=80", "intensity=10", StringComparison.Ordinal);
            File.WriteAllText(path, text, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Modifying 1 byte of Detail invalidates HMAC at seq=2.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Invalid HMAC", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_007_AuditChain_TamperOneByteInAction_Detected()
    {
        var dir = CreateTempDir("audit_action");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("tamper", "service_stop_blocked", "pid=4421");

            var text = File.ReadAllText(path, Encoding.UTF8).Replace("service_stop_blocked", "service_stop_allowed", StringComparison.Ordinal);
            File.WriteAllText(path, text, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Modifying Action on disk triggers Invalid HMAC failure.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Invalid HMAC", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_008_AuditChain_TamperOneHexCharInHmac_Detected()
    {
        var dir = CreateTempDir("audit_hmac");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            var e1 = writer.Append("auth", "unlock", "ok");

            char flipped = e1.HmacSha256[0] == '0' ? '1' : '0';
            string badMac = flipped + e1.HmacSha256[1..];
            var text = File.ReadAllText(path, Encoding.UTF8).Replace(e1.HmacSha256, badMac, StringComparison.Ordinal);
            File.WriteAllText(path, text, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Flipping 1 hex character of HmacSha256 fails constant-time verification.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Invalid HMAC", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_009_AuditChain_DeleteMiddleEntry_DetectsChainBreak()
    {
        var dir = CreateTempDir("audit_del");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "e1", "first");
            writer.Append("tamper", "e2", "deleted-attack-record");
            writer.Append("auth", "e3", "third");

            var lines = File.ReadAllLines(path).Where(static l => !string.IsNullOrWhiteSpace(l)).ToList();
            lines.RemoveAt(1);
            File.WriteAllLines(path, lines, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Deleting middle entry causes Chain break at seq=3.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Chain break", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_010_AuditChain_ReorderEntries_DetectsChainBreak()
    {
        var dir = CreateTempDir("audit_reorder");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "e1", "first");
            writer.Append("auth", "e2", "second");
            writer.Append("auth", "e3", "third");

            var lines = File.ReadAllLines(path).Where(static l => !string.IsNullOrWhiteSpace(l)).ToList();
            (lines[1], lines[2]) = (lines[2], lines[1]);
            File.WriteAllLines(path, lines, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Reordering entries breaks PrevHash linkage and fails VerifyChain.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Chain break", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_011_AuditChain_ReplayDuplicateEntry_DetectsChainBreak()
    {
        var dir = CreateTempDir("audit_replay");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "e1", "first");
            writer.Append("auth", "e2", "second");

            var lines = File.ReadAllLines(path).Where(static l => !string.IsNullOrWhiteSpace(l)).ToList();
            lines.Add(lines[1]); // replay entry 2
            File.WriteAllLines(path, lines, new UTF8Encoding(false));

            var reader = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Replaying a valid prior line breaks PrevHash chain continuity.
            var (valid, _, reason) = reader.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.Contains("Chain break", reason, StringComparison.Ordinal);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_012_AuditChain_TruncateAndForgeWithWrongKey_Detected()
    {
        var dir = CreateTempDir("audit_forge");
        try
        {
            var path = Path.Combine(dir, "audit.jsonl");
            var writer = new TamperEvidentAuditChain(TestAuditKeyA, path);
            writer.Append("auth", "e1", "legit-1");
            writer.Append("tamper", "e2", "real-alert");

            // Attacker truncates last line and appends forged entry using wrong key
            var lines = File.ReadAllLines(path).Where(static l => !string.IsNullOrWhiteSpace(l)).Take(1).ToList();
            File.WriteAllLines(path, lines, new UTF8Encoding(false));
            var forger = new TamperEvidentAuditChain(TestAuditKeyB, path);
            forger.Append("auth", "e2", "forged-benign");

            var verifier = new TamperEvidentAuditChain(TestAuditKeyA, path);

            // Expected: Forged tail entry signed with wrong key is rejected via HMAC or HIGH-21 head anchor mismatch.
            var (valid, _, reason) = verifier.VerifyChain();
            Assert.False(valid);
            Assert.NotNull(reason);
            Assert.True(
                reason.Contains("Invalid HMAC", StringComparison.Ordinal) ||
                reason.Contains("head anchor mismatch", StringComparison.Ordinal),
                $"Unexpected tamper reason: {reason}");
        }
        finally { TryDeleteDir(dir); }
    }

    [Theory]
    [InlineData("M07-013", 0, 1)]
    [InlineData("M07-014", 5, 5)]
    [InlineData("M07-015", 999, 8)]
    public void AuditChain_GetRecent_ClampsLimitAndReturnsNewestFirst(string testId, int requestedLimit, int expectedCount)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var chain = new TamperEvidentAuditChain(TestAuditKeyA);
        for (int i = 1; i <= 8; i++)
            chain.Append("cat", $"act_{i}", $"d_{i}");

        // Expected: GetRecent clamps limit to [1..500] and returns newest sequence first.
        var recent = chain.GetRecent(requestedLimit);
        Assert.Equal(expectedCount, recent.Count);
        Assert.Equal(8L, recent[0].Seq);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 2: WatchdogArbiter & MutualSupervisionPolicy (M07-016..M07-031)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("M07-016", 0, 1)]
    [InlineData("M07-017", 1, 1)]
    [InlineData("M07-018", 2, 2)]
    [InlineData("M07-019", 3, 5)]
    [InlineData("M07-020", 4, 15)]
    public void WatchdogArbiter_GradedBackoff_ScalesWithConsecutiveFailures(
        string testId, int deaths, int expectedBackoffSeconds)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        for (int i = 0; i < deaths; i++)
            arbiter.OnServiceDied(t0.AddSeconds(i));

        // Expected: Graded crash-loop backoff follows 1s -> 2s -> 5s -> 15s progression.
        Assert.Equal(TimeSpan.FromSeconds(expectedBackoffSeconds), arbiter.GetNextBackoffDelay());
    }

    [Fact]
    public void M07_021_WatchdogArbiter_ExceedingRollingBudget_EntersLockdown()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        for (int i = 0; i < WatchdogArbiter.BudgetMaxRestarts; i++)
            Assert.True(arbiter.OnServiceDied(t0.AddSeconds(i * 2)));

        // Expected: 6th death within 1 minute exhausts budget, enters InLockdown=true, returns false.
        bool sixthAllowed = arbiter.OnServiceDied(t0.AddSeconds(12));
        Assert.False(sixthAllowed);
        Assert.True(arbiter.InLockdown);
        Assert.NotNull(arbiter.LockdownUntil);
    }

    [Fact]
    public void M07_022_WatchdogArbiter_DuringLockdownCooldown_DeniesRestartThenRecovers()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        for (int i = 0; i <= WatchdogArbiter.BudgetMaxRestarts; i++)
            arbiter.OnServiceDied(t0.AddSeconds(i));

        // Expected: Restart denied at +15s during 30s cooldown, allowed again at +40s after cooldown.
        Assert.True(arbiter.InLockdown);
        Assert.False(arbiter.OnServiceDied(t0.AddSeconds(15)));
        Assert.True(arbiter.OnServiceDied(t0.AddSeconds(40)));
        Assert.False(arbiter.InLockdown);
    }

    [Fact]
    public void M07_023_WatchdogArbiter_HealthyHeartbeat_ResetsBackoffAndLockdown()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        for (int i = 0; i <= WatchdogArbiter.BudgetMaxRestarts; i++)
            arbiter.OnServiceDied(t0.AddSeconds(i));

        arbiter.OnHealthyHeartbeat(t0.AddMinutes(3));

        // Expected: Healthy heartbeat clears InLockdown, resets ConsecutiveStartupFailures=0, and trims old restarts.
        Assert.False(arbiter.InLockdown);
        Assert.Equal(0, arbiter.ConsecutiveStartupFailures);
        Assert.Equal(0, arbiter.RecentRestarts);
        Assert.Equal(TimeSpan.FromSeconds(Constants.WatchdogBackoffStep1Seconds), arbiter.GetNextBackoffDelay());
    }

    [Fact]
    public void M07_024_WatchdogArbiter_UpgradeWindow_SuppressesRestartAndFailureCount()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        arbiter.EnterUpgradeWindow(t0, TimeSpan.FromSeconds(60));

        // Expected: During authorized upgrade window, OnServiceDied returns false without incrementing failure count or lockdown.
        Assert.True(arbiter.IsInUpgradeWindow(t0.AddSeconds(30)));
        Assert.False(arbiter.OnServiceDied(t0.AddSeconds(30)));
        Assert.Equal(0, arbiter.ConsecutiveStartupFailures);
        Assert.False(arbiter.InLockdown);
    }

    [Fact]
    public void M07_025_WatchdogArbiter_UpgradeWindow_ClampsExcessiveDurationTo120s()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        arbiter.EnterUpgradeWindow(t0, TimeSpan.FromHours(5));

        // Expected: Upgrade window is strictly capped at Constants.UpgradeWindowSeconds (120s).
        Assert.True(arbiter.IsInUpgradeWindow(t0.AddSeconds(119)));
        Assert.False(arbiter.IsInUpgradeWindow(t0.AddSeconds(120)));
    }

    [Fact]
    public void M07_026_WatchdogArbiter_UpgradeWindow_ZeroDurationDefaultsToMaxWindow()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        arbiter.EnterUpgradeWindow(t0, TimeSpan.Zero);

        // Expected: Non-positive duration defaults to Constants.UpgradeWindowSeconds (120s).
        Assert.True(arbiter.IsInUpgradeWindow(t0.AddSeconds(60)));
        Assert.False(arbiter.IsInUpgradeWindow(t0.AddSeconds(121)));
    }

    [Fact]
    public void M07_027_WatchdogArbiter_SpacedOutDeathsOutsideWindow_NeverLockdown()
    {
        var arbiter = new WatchdogArbiter();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        // Expected: 10 deaths spaced 2 minutes apart always trim prior window and allow restart without lockdown.
        for (int i = 0; i < 10; i++)
            Assert.True(arbiter.OnServiceDied(t0.AddMinutes(i * 2)));
        Assert.False(arbiter.InLockdown);
    }

    [Fact]
    public void M07_028_MutualSupervisionPolicy_RequiresConsecutiveFailuresBeforeRestart()
    {
        var policy = new MutualSupervisionPolicy();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        // Expected: First 3 failures do not trigger restartNow; 4th consecutive failure triggers restartNow=true.
        for (int i = 0; i < Constants.HeartbeatFailuresBeforeRestart - 1; i++)
        {
            Assert.True(policy.OnConnectFailed(t0.AddSeconds(i), out bool restartNow));
            Assert.False(restartNow);
        }

        Assert.True(policy.OnConnectFailed(t0.AddSeconds(10), out bool trigger));
        Assert.True(trigger);
    }

    [Fact]
    public void M07_029_MutualSupervisionPolicy_ConnectSucceeded_ResetsFailureStreak()
    {
        var policy = new MutualSupervisionPolicy();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        for (int i = 0; i < Constants.HeartbeatFailuresBeforeRestart - 1; i++)
            policy.OnConnectFailed(t0.AddSeconds(i), out _);

        policy.OnConnectSucceeded(t0.AddSeconds(5));

        // Expected: After a successful connect, next single failure does NOT trigger restartNow.
        Assert.True(policy.OnConnectFailed(t0.AddSeconds(6), out bool restartNow));
        Assert.False(restartNow);
    }

    [Fact]
    public void M07_030_MutualSupervisionPolicy_EnforcesFiveRestartsPerMinuteBudget()
    {
        var policy = new MutualSupervisionPolicy();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        int restartsTriggered = 0;
        for (int burst = 0; burst < MutualSupervisionPolicy.MaxRestartsPerWindow; burst++)
        {
            for (int f = 0; f < Constants.HeartbeatFailuresBeforeRestart; f++)
            {
                policy.OnConnectFailed(t0.AddSeconds(burst * 5 + f), out bool r);
                if (r) restartsTriggered++;
            }
        }

        // Expected: 5 restarts allowed within 1 minute; 6th burst stands down (returns false, restartNow=false).
        Assert.Equal(MutualSupervisionPolicy.MaxRestartsPerWindow, restartsTriggered);
        bool withinBudget = true;
        bool sixthRestart = false;
        for (int f = 0; f < Constants.HeartbeatFailuresBeforeRestart; f++)
            withinBudget = policy.OnConnectFailed(t0.AddSeconds(40 + f), out sixthRestart);

        Assert.False(withinBudget);
        Assert.False(sixthRestart);
    }

    [Fact]
    public void M07_031_MutualSupervisionPolicy_BudgetRecoversAfterOneMinute()
    {
        var policy = new MutualSupervisionPolicy();
        var t0 = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

        for (int burst = 0; burst < MutualSupervisionPolicy.MaxRestartsPerWindow; burst++)
            for (int f = 0; f < Constants.HeartbeatFailuresBeforeRestart; f++)
                policy.OnConnectFailed(t0.AddSeconds(burst), out _);

        // Expected: After >1 minute elapses, rolling window trims and next burst triggers restartNow=true.
        bool restarted = false;
        for (int f = 0; f < Constants.HeartbeatFailuresBeforeRestart; f++)
            policy.OnConnectFailed(t0.AddSeconds(70 + f), out restarted);

        Assert.True(restarted);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 3: HeartbeatCodec (M07-032..M07-043)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void M07_032_HeartbeatCodec_RoundTripWithoutPid_Succeeds()
    {
        var ts = new DateTimeOffset(2026, 12, 3, 14, 15, 30, TimeSpan.Zero);
        var frame = HeartbeatCodec.Encode(ts);

        // Expected: Frame starts with HEARTBEAT|, decodes exact UTC timestamp, and processId is null.
        Assert.StartsWith(HeartbeatCodec.Prefix, frame, StringComparison.Ordinal);
        Assert.True(HeartbeatCodec.TryDecode(frame, out var decoded, out var pid));
        Assert.Equal(ts, decoded);
        Assert.Null(pid);
    }

    [Theory]
    [InlineData("M07-033", 1234)]
    [InlineData("M07-034", 65535)]
    public void HeartbeatCodec_RoundTripWithPositivePid_PreservesPid(string testId, int expectedPid)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var ts = new DateTimeOffset(2026, 12, 3, 14, 15, 30, TimeSpan.Zero);
        var frame = HeartbeatCodec.Encode(ts, expectedPid);

        // Expected: Positive PID is encoded and decoded verbatim alongside UTC timestamp.
        Assert.True(HeartbeatCodec.TryDecode(frame, out var decoded, out var pid));
        Assert.Equal(ts, decoded);
        Assert.Equal(expectedPid, pid);
    }

    [Fact]
    public void M07_035_HeartbeatCodec_NonPositivePid_OmitsPidSegment()
    {
        var ts = new DateTimeOffset(2026, 12, 3, 14, 15, 30, TimeSpan.Zero);
        var frameZero = HeartbeatCodec.Encode(ts, 0);
        var frameNeg = HeartbeatCodec.Encode(ts, -42);

        // Expected: Zero or negative PIDs omit the PID segment and decode with null processId.
        Assert.True(HeartbeatCodec.TryDecode(frameZero, out _, out var pid0));
        Assert.True(HeartbeatCodec.TryDecode(frameNeg, out _, out var pidNeg));
        Assert.Null(pid0);
        Assert.Null(pidNeg);
    }

    [Theory]
    [InlineData("M07-036", null)]
    [InlineData("M07-037", "")]
    [InlineData("M07-038", "PING|2026-12-03T12:00:00Z")]
    [InlineData("M07-039", "HEARTBEAT|not-a-timestamp")]
    [InlineData("M07-040", "HEARTBEAT|2026-12-03T12:00:00Z|0")]
    [InlineData("M07-041", "HEARTBEAT|2026-12-03T12:00:00Z|-9")]
    [InlineData("M07-042", "HEARTBEAT|2026-12-03T12:00:00Z|notapid")]
    public void HeartbeatCodec_MalformedOrTamperedFrame_ReturnsFalse(string testId, string? rawLine)
    {
        Assert.False(string.IsNullOrEmpty(testId));

        // Expected: Malformed, truncated, or invalid-PID heartbeat lines return false (watchdog restart trigger).
        Assert.False(HeartbeatCodec.TryDecode(rawLine, out _, out _));
    }

    [Fact]
    public void M07_043_HeartbeatCodec_StaleTimestampExceedingSkew_Detected()
    {
        var now = new DateTimeOffset(2026, 12, 3, 14, 15, 30, TimeSpan.Zero);
        var stale = now.AddSeconds(-(Constants.MaxHeartbeatSkewSeconds + 5));
        var frame = HeartbeatCodec.Encode(stale, 4242);

        // Expected: Decoded timestamp skew exceeds Constants.MaxHeartbeatSkewSeconds (10s).
        Assert.True(HeartbeatCodec.TryDecode(frame, out var decoded, out var pid));
        Assert.Equal(4242, pid);
        Assert.True(Math.Abs((now - decoded).TotalSeconds) > Constants.MaxHeartbeatSkewSeconds);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 4: UninstallProtection (M07-044..M07-063)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void M07_044_UninstallVerifier_SeedAndVerify_SucceedsOnExactPassword()
    {
        var (hash, salt) = UninstallVerifier.SeedPassword("StrongMagen#2026");

        // Expected: PBKDF2-SHA256 600k seed produces 32B hash, 16B salt, and timing-safe Verify returns true.
        Assert.Equal(Constants.Pbkdf2HashSizeBytes, hash.Length);
        Assert.Equal(Constants.Pbkdf2SaltSizeBytes, salt.Length);
        Assert.True(UninstallVerifier.Verify("StrongMagen#2026", hash, salt));
    }

    [Theory]
    [InlineData("M07-045", "WrongPassword!")]
    [InlineData("M07-046", "")]
    public void UninstallVerifier_WrongOrEmptyPassword_ReturnsFalse(string testId, string candidate)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var (hash, salt) = UninstallVerifier.SeedPassword("StrongMagen#2026");

        // Expected: Wrong or empty password fails timing-safe verification without throwing.
        Assert.False(UninstallVerifier.Verify(candidate, hash, salt));
    }

    [Theory]
    [InlineData("M07-047", 16, 16)]
    [InlineData("M07-048", 32, 4)]
    public void UninstallVerifier_TruncatedHashOrSalt_ReturnsFalse(string testId, int hashLen, int saltLen)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var badHash = new byte[hashLen];
        var badSalt = new byte[saltLen];

        // Expected: Invalid hash length (!=32) or short salt (<8) immediately returns false.
        Assert.False(UninstallVerifier.Verify("StrongMagen#2026", badHash, badSalt));
    }

    [Fact]
    public void M07_049_UninstallVerifier_WriteU16BigEndian_WritesNetworkByteOrder()
    {
        Span<byte> buf = stackalloc byte[2];
        UninstallVerifier.WriteU16BigEndian(buf, 8080);

        // Expected: 8080 (0x1F90) serializes as [0x1F, 0x90] big-endian.
        Assert.Equal(0x1F, buf[0]);
        Assert.Equal(0x90, buf[1]);
    }

    [Fact]
    public void M07_050_SecretStore_SetupPassword_ValidatesInputsAndPreventsDuplicateSetup()
    {
        var dir = CreateTempDir("secret_setup");
        try
        {
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);

            // Expected: Short password and invalid email fail; valid setup returns MAGEN- offline key; second setup fails.
            Assert.False(store.SetupPassword("short", "parent@example.com").Ok);
            Assert.False(store.SetupPassword("ValidPass#2026", "not-an-email").Ok);

            var (ok, err, offlineKey) = store.SetupPassword("ValidPass#2026", "Parent@Example.COM");
            Assert.True(ok);
            Assert.Null(err);
            Assert.NotNull(offlineKey);
            Assert.StartsWith("MAGEN-", offlineKey, StringComparison.Ordinal);
            Assert.True(store.HasPassword());

            var second = store.SetupPassword("AnotherPass#2026", "other@example.com");
            Assert.False(second.Ok);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_051_SecretStore_BruteForceLockout_EngagesAfterThreeFailuresAndClearsOnRecovery()
    {
        var dir = CreateTempDir("secret_lockout");
        try
        {
            var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false, clock: () => now);
            store.SavePassword("MasterSecret#99");

            // Expected: 3 wrong passwords trigger lockout (remaining > 0); valid password rejected during lockout; succeeds after expiry.
            Assert.False(store.VerifyPassword("wrong-1"));
            Assert.False(store.IsLockedOut(out _));
            Assert.False(store.VerifyPassword("wrong-2"));
            Assert.False(store.IsLockedOut(out _));
            Assert.False(store.VerifyPassword("wrong-3"));
            Assert.True(store.IsLockedOut(out var remaining));
            Assert.True(remaining > TimeSpan.Zero);

            Assert.False(store.VerifyPassword("MasterSecret#99"));

            now = now.AddSeconds(DpapiMachineSecretStore.BaseBackoffSeconds + 2);
            Assert.False(store.IsLockedOut(out _));
            Assert.True(store.VerifyPassword("MasterSecret#99"));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_052_SecretStore_ChangePassword_EnforcesCurrentPasswordAndLength()
    {
        var dir = CreateTempDir("secret_change");
        try
        {
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);
            store.SavePassword("InitialPass#1");

            // Expected: Wrong current password or short new password fails; valid change updates credential.
            Assert.False(store.ChangePassword("WrongCurrent#1", "NewValidPass#2").Ok);
            Assert.False(store.ChangePassword("InitialPass#1", "short").Ok);
            Assert.True(store.ChangePassword("InitialPass#1", "NewValidPass#2").Ok);
            Assert.False(store.VerifyPassword("InitialPass#1"));
            Assert.True(store.VerifyPassword("NewValidPass#2"));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_053_SecretStore_OfflineRecoveryKey_IsSingleUseAndResetsPassword()
    {
        var dir = CreateTempDir("secret_offline");
        try
        {
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);
            var (_, _, offlineKey) = store.SetupPassword("InitialPass#1", "trustee@example.com");
            Assert.NotNull(offlineKey);

            // Expected: First use of offline recovery key resets password; second replay fails (single-use invalidated).
            var first = store.VerifyOfflineRecoveryKeyAndResetPassword(offlineKey!, "RecoveredPass#2026");
            Assert.True(first.Ok);
            Assert.True(store.VerifyPassword("RecoveredPass#2026"));

            var replay = store.VerifyOfflineRecoveryKeyAndResetPassword(offlineKey!, "ThirdPass#2026");
            Assert.False(replay.Ok);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_054_SecretStore_HkdfDerivedConfigAndAuditKeys_Are32BytesAndDomainSeparated()
    {
        var dir = CreateTempDir("secret_hkdf");
        try
        {
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);
            var cfgKey = store.TryGetOrCreateConfigEncryptionKey32();
            var auditKey = store.TryGetOrCreateAuditHmacKey32();

            // Expected: Both derived keys are 32 bytes, non-null, deterministic on re-read, and cryptographically distinct.
            Assert.NotNull(cfgKey);
            Assert.NotNull(auditKey);
            Assert.Equal(32, cfgKey!.Length);
            Assert.Equal(32, auditKey!.Length);
            Assert.False(cfgKey.SequenceEqual(auditKey));
            Assert.True(cfgKey.SequenceEqual(store.TryGetOrCreateConfigEncryptionKey32()!));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_055_SecretStore_MaskedRecoveryEmail_ProtectsPlaintextPrivacy()
    {
        var dir = CreateTempDir("secret_mask");
        try
        {
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);
            store.SaveRecoveryEmail("  Yair.Trustee@Example.ORG ");

            // Expected: Email is normalized lowercase, SHA-256 hashed to 64 hex chars, and masked as y***e@example.org.
            var masked = store.GetMaskedRecoveryEmail();
            var hash = store.GetRecoveryEmailHashHex();
            Assert.Equal("y***e@example.org", masked);
            Assert.NotNull(hash);
            Assert.Equal(64, hash!.Length);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_056_OfflineChallengeVerifier_Unconfigured_FailsClosed()
    {
        var verifier = new OfflineChallengeResponseVerifier();
        var challenge = verifier.IssueChallenge();
        var dummySig = new byte[64];

        // Expected: Unconfigured verifier reports IsConfigured=false and fails closed on VerifySignedChallenge.
        Assert.False(verifier.IsConfigured);
        Assert.False(verifier.VerifySignedChallenge(challenge, dummySig));
    }

    [Fact]
    public void M07_057_OfflineChallengeVerifier_WrongPublicKeySize_ThrowsArgumentException()
    {
        // Expected: Non-32-byte Ed25519 public key rejected eagerly at construction.
        Assert.Throws<ArgumentException>(() => new OfflineChallengeResponseVerifier(new byte[16], (_, _, _) => true));
    }

    [Fact]
    public void M07_058_OfflineChallengeVerifier_SingleUseAndExpiry_Enforced()
    {
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        var pub = new byte[32];
        var verifier = new OfflineChallengeResponseVerifier(pub, (_, _, _) => true, () => now);
        var c1 = verifier.IssueChallenge(TimeSpan.FromMinutes(5));
        var c2 = verifier.IssueChallenge(TimeSpan.FromMinutes(5));
        var sig = new byte[64];

        // Expected: Valid challenge verifies once, replay fails, and expired challenge fails.
        Assert.True(verifier.IsConfigured);
        Assert.True(verifier.VerifySignedChallenge(c1, sig));
        Assert.False(verifier.VerifySignedChallenge(c1, sig));

        now = now.AddMinutes(6);
        Assert.False(verifier.VerifySignedChallenge(c2, sig));
    }

    [Fact]
    public void M07_059_RsaRecoveryVerifier_MalformedOrWeakPem_FailsClosed()
    {
        var bad = new RsaRecoveryChallengeVerifier("-----BEGIN PUBLIC KEY-----\nINVALID\n-----END PUBLIC KEY-----");
        using var rsa1024 = RSA.Create(1024);
        var weak = new RsaRecoveryChallengeVerifier(rsa1024.ExportSubjectPublicKeyInfoPem());

        // Expected: Malformed PEM and sub-2048-bit RSA keys are rejected (IsConfigured=false).
        Assert.False(bad.IsConfigured);
        Assert.False(weak.IsConfigured);
    }

    [Fact]
    public void M07_060_RsaRecoveryVerifier_Rsa2048_V1SignVerifyAndSingleUseReplayRejection()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var emailHash = DpapiMachineSecretStore.HashEmailHex("parent@example.com");
        var challenge = verifier.IssueChallenge(emailHash);
        var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Expected: Valid RSA-SHA256 signature verifies once with matching email hash; replay returns false.
        Assert.True(verifier.IsConfigured);
        Assert.True(verifier.VerifySignedResetToken(challenge, sig, emailHash));
        Assert.False(verifier.VerifySignedResetToken(challenge, sig, emailHash));
    }

    [Fact]
    public void M07_061_RsaRecoveryVerifier_WrongEmailHashBinding_Rejected()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var emailHash = DpapiMachineSecretStore.HashEmailHex("parent@example.com");
        var wrongHash = DpapiMachineSecretStore.HashEmailHex("attacker@evil.com");
        var challenge = verifier.IssueChallenge(emailHash);
        var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Expected: Mismatched expectedEmailHashHex rejects even a cryptographically valid signature.
        Assert.False(verifier.VerifySignedResetToken(challenge, sig, wrongHash));
    }

    [Fact]
    public void M07_062_RsaRecoveryVerifier_ForgedSignature_Rejected()
    {
        using var rsa = RSA.Create(2048);
        using var attackerRsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var emailHash = DpapiMachineSecretStore.HashEmailHex("parent@example.com");
        var challenge = verifier.IssueChallenge(emailHash);
        var forgedSig = Convert.ToBase64String(attackerRsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Expected: Signature produced by a different RSA private key is rejected.
        Assert.False(verifier.VerifySignedResetToken(challenge, forgedSig, emailHash));
    }

    [Fact]
    public void M07_063_RsaRecoveryVerifier_V2Challenge_SealsTrusteeEmailAndVerifies()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var challengeV2 = verifier.IssueChallengeV2("trustee@example.com", "DESKTOP-MAGEN");
        var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challengeV2), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Expected: MAGEN-R2 challenge does not expose plaintext email and verifies with matching email hash.
        Assert.StartsWith(RsaRecoveryChallengeVerifier.ProtocolPrefixV2, challengeV2, StringComparison.Ordinal);
        Assert.DoesNotContain("trustee@example.com", challengeV2, StringComparison.OrdinalIgnoreCase);
        Assert.True(verifier.VerifySignedResetToken(challengeV2, sig, DpapiMachineSecretStore.HashEmailHex("trustee@example.com")));
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 5: TrustClassifier & ProcessCorrelationTable (M07-064..M07-082)
    // ═══════════════════════════════════════════════════════════════════════

    private sealed class StubReputationProvider : IProcessReputationProvider
    {
        private readonly Dictionary<uint, (string? Path, bool? Signed, string? Publisher)> _map = new();
        public int LookupCount { get; private set; }

        public void Set(uint pid, string? path, bool? signed, string? publisher)
            => _map[pid] = (path, signed, publisher);

        public string? GetImagePath(uint pid)
        {
            LookupCount++;
            return _map.TryGetValue(pid, out var v) ? v.Path : null;
        }

        public bool? IsSignatureValid(string imagePath)
            => _map.Values.FirstOrDefault(v => string.Equals(v.Path, imagePath, StringComparison.OrdinalIgnoreCase)).Signed;

        public string? GetSignerPublisher(string imagePath)
            => _map.Values.FirstOrDefault(v => string.Equals(v.Path, imagePath, StringComparison.OrdinalIgnoreCase)).Publisher;
    }

    [Theory]
    [InlineData("M07-064", @"C:\Program Files\Google\Chrome\Application\chrome.exe")]
    [InlineData("M07-065", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")]
    [InlineData("M07-066", @"C:\Program Files\Mozilla Firefox\firefox.exe")]
    [InlineData("M07-067", @"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe")]
    [InlineData("M07-068", @"C:\Users\user\Desktop\Tor Browser\tor.exe")]
    public void TrustClassifier_PinnedBrowsers_NeverReceiveTrustedSystemBypass(string testId, string browserPath)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var rep = new StubReputationProvider();
        rep.Set(1001, browserPath, signed: true, publisher: "Microsoft Corporation");
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules: [new TrustRule("ms-trusted", TrustRuleMatchType.PublisherExact, "Microsoft Corporation", TrafficTrust.TrustedSystem, RequireSignature: true)]);
        var classifier = new TrustClassifier(rep, policy, _ => 100L);

        // Expected: Pinned browser is forced to UntrustedWeb / InspectFull despite matching TrustedSystem rule.
        var decision = classifier.Classify(1001, nowTicks: 1000L);
        Assert.Equal(TrafficTrust.UntrustedWeb, decision.Trust);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
    }

    [Theory]
    [InlineData("M07-069", @"C:\Windows\System32\curl.exe")]
    [InlineData("M07-070", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData("M07-071", @"C:\Windows\System32\certutil.exe")]
    [InlineData("M07-072", @"C:\Windows\System32\mshta.exe")]
    [InlineData("M07-073", @"C:\Program Files\WindowsApps\winget.exe")]
    public void TrustClassifier_DualUseLolBins_NeverReceiveTrustedSystemBypass(string testId, string lolBinPath)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var rep = new StubReputationProvider();
        rep.Set(2001, lolBinPath, signed: true, publisher: "Microsoft Corporation");
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules: [new TrustRule("ms-trusted", TrustRuleMatchType.PublisherExact, "Microsoft Corporation", TrafficTrust.TrustedSystem, RequireSignature: true)]);
        var classifier = new TrustClassifier(rep, policy, _ => 200L);

        // Expected: Microsoft-signed dual-use LOLBin is pinned to UntrustedWeb / InspectFull to prevent bypass.
        var decision = classifier.Classify(2001, nowTicks: 2000L);
        Assert.Equal(TrafficTrust.UntrustedWeb, decision.Trust);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
    }

    [Fact]
    public void M07_074_TrustClassifier_PolicyBlockedRule_TakesPrecedenceOverAllowRules()
    {
        var rep = new StubReputationProvider();
        rep.Set(3001, @"C:\Tools\bypass_vpn.exe", signed: true, publisher: "TrustedVendor");
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules:
            [
                new TrustRule("allow-vendor", TrustRuleMatchType.PublisherExact, "TrustedVendor", TrafficTrust.TrustedSystem, RequireSignature: true),
                new TrustRule("block-vpn", TrustRuleMatchType.FileNameExact, "bypass_vpn.exe", TrafficTrust.PolicyBlocked, RequireSignature: false)
            ]);
        var classifier = new TrustClassifier(rep, policy, _ => 300L);

        // Expected: Pass-1 PolicyBlocked rule wins over earlier TrustedSystem rule, returning TrustAction.Block.
        var decision = classifier.Classify(3001, nowTicks: 3000L);
        Assert.Equal(TrafficTrust.PolicyBlocked, decision.Trust);
        Assert.Equal(TrustAction.Block, decision.Action);
    }

    [Fact]
    public void M07_075_TrustClassifier_UnsignedBinaryWithRequireSignature_FailsSafeToInspect()
    {
        var rep = new StubReputationProvider();
        rep.Set(3002, @"C:\Windows\System32\spoofed_updater.exe", signed: false, publisher: "Microsoft Corporation");
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules: [new TrustRule("sys-prefix", TrustRuleMatchType.PathPrefix, @"C:\Windows\System32\", TrafficTrust.TrustedSystem, RequireSignature: true)]);
        var classifier = new TrustClassifier(rep, policy, _ => 300L);

        // Expected: Unsigned executable matching a signature-required rule fails safe to InspectFull.
        var decision = classifier.Classify(3002, nowTicks: 3000L);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
        Assert.NotEqual(TrafficTrust.TrustedSystem, decision.Trust);
    }

    [Fact]
    public void M07_076_TrustClassifier_PidReuseWithDifferentStartTime_PreventsCacheSpoofing()
    {
        var rep = new StubReputationProvider();
        rep.Set(4001, @"C:\Windows\System32\wuauclt.exe", signed: true, publisher: "Microsoft Corporation");
        var policy = new TrustPolicyDocument(
            TrustEnabled: true,
            Rules: [new TrustRule("ms-trusted", TrustRuleMatchType.PublisherExact, "Microsoft Corporation", TrafficTrust.TrustedSystem, RequireSignature: true)]);

        long currentStartTime = 1000L;
        var classifier = new TrustClassifier(rep, policy, _ => currentStartTime);

        var first = classifier.Classify(4001, nowTicks: 5000L);
        Assert.Equal(TrafficTrust.TrustedSystem, first.Trust);

        // Simulate PID reuse: same PID 4001, new process start time, now chrome.exe!
        currentStartTime = 9999L;
        rep.Set(4001, @"C:\Program Files\Google\Chrome\Application\chrome.exe", signed: true, publisher: "Microsoft Corporation");
        var reused = classifier.Classify(4001, nowTicks: 5001L);

        // Expected: Cache keyed by (PID, StartTimeTicks) misses on PID reuse and classifies reused browser as UntrustedWeb.
        Assert.Equal(TrafficTrust.UntrustedWeb, reused.Trust);
        Assert.Equal(TrustAction.InspectFull, reused.Action);
    }

    [Fact]
    public void M07_077_TrustClassifier_PidZeroOrMissingPath_FailsSafeToInspect()
    {
        var rep = new StubReputationProvider();
        var policy = new TrustPolicyDocument(TrustEnabled: true, Rules: []);
        var classifier = new TrustClassifier(rep, policy, _ => 100L);

        // Expected: PID 0 and unresolvable PID both fail safe to InspectFull without throwing.
        Assert.Equal(TrustAction.InspectFull, classifier.Classify(0, 1000L).Action);
        Assert.Equal(TrustAction.InspectFull, classifier.Classify(9876, 1000L).Action);
    }

    [Fact]
    public void M07_078_ProcessCorrelationTable_ConnectLookupRemoveAndExpiry()
    {
        using var table = new ProcessCorrelationTable(
            classifyHeadless: pid => pid == 200,
            ttl: TimeSpan.FromSeconds(10),
            sweepInterval: Timeout.InfiniteTimeSpan);

        long t0 = 1_000_000_000L;
        table.OnConnect(200, 0x7F000001u, 50000, FlowInfo.ProtoTcp, t0);

        // Expected: Active entry resolves PID=200/IsHeadless=true, expires past TTL, and removes cleanly.
        Assert.True(table.TryGet(0x7F000001u, 50000, FlowInfo.ProtoTcp, t0 + TimeSpan.FromSeconds(5).Ticks, out uint pid, out bool headless));
        Assert.Equal(200u, pid);
        Assert.True(headless);

        Assert.False(table.TryGet(0x7F000001u, 50000, FlowInfo.ProtoTcp, t0 + TimeSpan.FromSeconds(20).Ticks, out _, out _));
        Assert.Equal(0, table.Count);
    }

    [Fact]
    public void M07_079_ProcessCorrelationTable_UpdateDecisionWithExpectedPid_BlocksStalePortReuseWrite()
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 1_000_000L;
        table.OnConnect(500, 0x0A000001u, 55000, FlowInfo.ProtoTcp, t0);
        // Ephemeral port reused immediately by PID 600
        table.OnConnect(600, 0x0A000001u, 55000, FlowInfo.ProtoTcp, t0 + 10);

        // Stale async classification finishes for old PID 500
        var staleTrusted = TrustDecision.TrustedSystem("old-rule", "old.exe");
        table.UpdateDecision(0x0A000001u, 55000, FlowInfo.ProtoTcp, expectedPid: 500, in staleTrusted);

        // Expected: Stale UpdateDecision for PID 500 is ignored; entry remains PID 600 with HasDecision=false.
        Assert.True(table.TryGetWithDecision(0x0A000001u, 55000, FlowInfo.ProtoTcp, t0 + 20, out uint pid, out _, out bool hasDecision, out _));
        Assert.Equal(600u, pid);
        Assert.False(hasDecision);
    }

    [Fact]
    public void M07_080_ProcessCorrelationTable_UdpWildcardFallback_ResolvesInaddrAnySocket()
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 1_000_000L;
        var decision = TrustDecision.TrustedSystem("dns-client", "svchost.exe");
        table.RegisterFullWithDecision(777, 0u, 53123, FlowInfo.ProtoUdp, isHeadless: true, in decision, t0);

        // Expected: Outbound UDP packet with concrete NIC IP falls back to (0, 53123, UDP) wildcard entry.
        Assert.True(table.TryGetWithDecision(0xC0A8010Au, 53123, FlowInfo.ProtoUdp, t0 + 10, out uint pid, out _, out bool hasDec, out var resolved));
        Assert.Equal(777u, pid);
        Assert.True(hasDec);
        Assert.Equal(TrafficTrust.TrustedSystem, resolved!.Trust);
    }

    [Fact]
    public void M07_081_ProcessCorrelationTable_Ipv6DualStack_CorrelatesAndRemoves()
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 1_000_000L;
        var v6 = IPAddress.Parse("2001:db8::42");
        table.OnConnectV6(888, v6, 44321, FlowInfo.ProtoTcp, t0);

        // Expected: IPv6 flow correlates via UInt128 key and is removed cleanly by RemoveV6.
        Assert.True(table.TryGetV6(v6, 44321, FlowInfo.ProtoTcp, t0 + 10, out uint pid, out _));
        Assert.Equal(888u, pid);
        Assert.True(table.RemoveV6(v6, 44321, FlowInfo.ProtoTcp));
        Assert.False(table.TryGetV6(v6, 44321, FlowInfo.ProtoTcp, t0 + 20, out _, out _));
    }

    [Fact]
    public void M07_082_ProcessCorrelationTable_CapacityOverflow_EvictsBoundedWithoutThrowing()
    {
        using var table = new ProcessCorrelationTable(capacity: 20, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 1_000_000L;
        for (ushort p = 1; p <= 50; p++)
            table.OnConnect(1000u + p, 0x0A000001u, p, FlowInfo.ProtoTcp, t0 + p);

        // Expected: Capacity bound triggers batch FIFO eviction keeping Count <= 21 without throwing.
        Assert.True(table.Count <= 21);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 6: SystemResourceGovernor, ResourceGovernor & AdmissionControl (M07-083..M07-096)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("M07-083", false, 100, false, 20.0, 0.30, 0, ResourcePressureLevel.Nominal)]
    [InlineData("M07-084", true, 20, false, 20.0, 0.30, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData("M07-085", false, 80, true, 20.0, 0.30, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData("M07-086", false, 100, false, 78.0, 0.40, 0, ResourcePressureLevel.Elevated)]
    [InlineData("M07-087", false, 100, false, 20.0, 0.40, 8, ResourcePressureLevel.Elevated)]
    [InlineData("M07-088", false, 100, false, 95.0, 0.50, 0, ResourcePressureLevel.Critical)]
    public void SystemResourceGovernor_ClassifyPressure_MapsHardwareSignalsAccurately(
        string testId, bool onBattery, int batteryPct, bool batterySaver,
        double cpuPct, double memLoad, int pendingJobs, ResourcePressureLevel expected)
    {
        Assert.False(string.IsNullOrEmpty(testId));

        // Expected: Pressure classifier deterministically maps CPU/RAM/Battery/Queue telemetry to exact pressure tier.
        var actual = SystemResourceGovernor.ClassifyPressure(onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void M07_089_SystemResourceGovernor_Snapshot_ReportsPendingJobsAndValidMultipliers()
    {
        var gov = new SystemResourceGovernor();
        gov.ReportPendingRingJobs(Constants.ResourceHighQueueDepth + 4);
        var snap = gov.GetCurrentSnapshot();

        // Expected: Snapshot reflects reported pending queue depth and bounded budget multipliers in (0, 1].
        Assert.Equal(Constants.ResourceHighQueueDepth + 4, snap.PendingRingJobs);
        Assert.True(snap.Pressure is ResourcePressureLevel.Elevated or ResourcePressureLevel.Critical);
        Assert.InRange(snap.TileBudgetMultiplier, 0.35, 1.0);
        Assert.InRange(snap.VideoSampleBudgetMultiplier, 0.40, 1.0);
    }

    [Fact]
    public void M07_090_ResourceGovernor_NamespaceBudgets_EnforceCapAndReleaseAccurately()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        gov.UpdateBudgets(historyBytes: 1024, scoreCacheBytes: 1024, whitelistBytes: 1024, blacklistBytes: 1024);

        // Expected: Reserves payload + 96B overhead, rejects overflow when full, reclaims bytes on Release.
        Assert.True(gov.TryReserveAndCommit(CacheNamespace.ScoreCache, 500));
        Assert.Equal(596L, gov.Used(CacheNamespace.ScoreCache));
        Assert.False(gov.TryReserveAndCommit(CacheNamespace.ScoreCache, 500));
        gov.CountOverflow(CacheNamespace.ScoreCache);
        Assert.Equal(1L, gov.Overflow(CacheNamespace.ScoreCache));

        gov.Release(CacheNamespace.ScoreCache, 500);
        Assert.Equal(0L, gov.Used(CacheNamespace.ScoreCache));
    }

    [Fact]
    public void M07_091_ResourceGovernor_UpdateBudgets_ClampsBelowMinimumTo1024Bytes()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        gov.UpdateBudgets(historyBytes: 10, scoreCacheBytes: -50, whitelistBytes: 0, blacklistBytes: 512);

        // Expected: All namespace budgets clamp safely to at least 1024 bytes.
        Assert.Equal(1024L, gov.Budget(CacheNamespace.VisitHistory));
        Assert.Equal(1024L, gov.Budget(CacheNamespace.ScoreCache));
        Assert.Equal(1024L, gov.Budget(CacheNamespace.DynamicWhitelist));
        Assert.Equal(1024L, gov.Budget(CacheNamespace.DynamicBlacklist));
    }

    [Fact]
    public void M07_092_AdmissionControl_OverloadSaturation_FailsClosedWithSafeDefaultBlock()
    {
        var admission = new AdmissionControl(maxInFlight: 2);
        var reqId = Guid.NewGuid();

        var d1 = admission.Decide(0.50, "img", headless: false);
        var d2 = admission.Decide(0.50, "video", headless: false);
        var d3 = admission.Decide(0.50, "img", headless: false, reqId);

        // Expected: First 2 gray items escalate; 3rd saturates queue and fails closed (SafeDefaultBlock / SafeDefaultOverload).
        Assert.Equal(AdmissionKind.Escalate, d1.Kind);
        Assert.Equal(AdmissionKind.Escalate, d2.Kind);
        Assert.Equal(2, admission.InFlight);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, d3.Kind);
        Assert.Equal(ReasonCode.SafeDefaultOverload, d3.Reason);
        Assert.NotNull(d3.SafeDefaultVerdict);
        Assert.Equal(reqId, d3.SafeDefaultVerdict!.RequestId);
        Assert.Equal(ActionDirective.BlockConnection, d3.SafeDefaultVerdict.Directive);
    }

    [Theory]
    [InlineData("M07-093", double.NaN)]
    [InlineData("M07-094", double.PositiveInfinity)]
    [InlineData("M07-095", double.NegativeInfinity)]
    public void AdmissionControl_NonFiniteProbability_FailsClosed(string testId, double badProbability)
    {
        Assert.False(string.IsNullOrEmpty(testId));
        var admission = new AdmissionControl(maxInFlight: 8);

        // Expected: NaN / Infinity probabilities fail closed with SafeDefaultBlock and FailClosedError.
        var decision = admission.Decide(badProbability, "img", headless: false);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, decision.Kind);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void M07_096_AdmissionControl_DoubleRelease_NeverUnderflowsInFlightBelowZero()
    {
        var admission = new AdmissionControl(maxInFlight: 4);
        admission.Decide(0.50, "img", headless: false);
        admission.Release();
        admission.Release();
        admission.Release();

        // Expected: CAS release loop clamps InFlight cleanly at 0 without negative underflow.
        Assert.Equal(0, admission.InFlight);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 7: Ed25519, Manifest SHA-256, Phase4Envelope & ConfigApi (M07-097..M07-112)
    // ═══════════════════════════════════════════════════════════════════════

    // Official RFC 8032 §7.1 Test Vector 1 (empty message)
    private static readonly byte[] Rfc8032Vec1Pub = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static readonly byte[] Rfc8032Vec1Sig = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    // Official RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72)
    private static readonly byte[] Rfc8032Vec2Pub = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    private static readonly byte[] Rfc8032Vec2Sig = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

    [Fact]
    public void M07_097_DnsEd25519Verifier_Rfc8032Vector1_EmptyMessage_VerifiesTrue()
    {
        // Expected: RFC 8032 Test Vector 1 verifies true in pure-C# Ed25519 verifier.
        Assert.True(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, Rfc8032Vec1Sig, Rfc8032Vec1Pub));
    }

    [Fact]
    public void M07_098_DnsEd25519Verifier_Rfc8032Vector2_OneByteMessage_VerifiesTrue()
    {
        ReadOnlySpan<byte> msg = [0x72];

        // Expected: RFC 8032 Test Vector 2 verifies true.
        Assert.True(DnsEd25519Verifier.Verify(msg, Rfc8032Vec2Sig, Rfc8032Vec2Pub));
    }

    [Fact]
    public void M07_099_DnsEd25519Verifier_FlippedBitInSignature_ReturnsFalse()
    {
        var tamperedSig = (byte[])Rfc8032Vec2Sig.Clone();
        tamperedSig[17] ^= 0x01;
        ReadOnlySpan<byte> msg = [0x72];

        // Expected: Flipping 1 bit in a valid 64-byte signature immediately fails verification.
        Assert.False(DnsEd25519Verifier.Verify(msg, tamperedSig, Rfc8032Vec2Pub));
    }

    [Fact]
    public void M07_100_DnsEd25519Verifier_FlippedBitInMessage_ReturnsFalse()
    {
        ReadOnlySpan<byte> tamperedMsg = [0x73];

        // Expected: Flipping 1 bit in the signed message fails verification.
        Assert.False(DnsEd25519Verifier.Verify(tamperedMsg, Rfc8032Vec2Sig, Rfc8032Vec2Pub));
    }

    [Fact]
    public void M07_101_DnsEd25519Verifier_WrongPublicKey_ReturnsFalse()
    {
        ReadOnlySpan<byte> msg = [0x72];

        // Expected: Verifying Vector 2 signature against Vector 1 public key returns false.
        Assert.False(DnsEd25519Verifier.Verify(msg, Rfc8032Vec2Sig, Rfc8032Vec1Pub));
    }

    [Fact]
    public void M07_102_DnsEd25519Verifier_TruncatedSignatureOrKey_ReturnsFalse()
    {
        ReadOnlySpan<byte> msg = [0x72];

        // Expected: Truncated signature (63B) or truncated public key (31B) returns false.
        Assert.False(DnsEd25519Verifier.Verify(msg, Rfc8032Vec2Sig.AsSpan(0, 63), Rfc8032Vec2Pub));
        Assert.False(DnsEd25519Verifier.Verify(msg, Rfc8032Vec2Sig, Rfc8032Vec2Pub.AsSpan(0, 31)));
    }

    [Fact]
    public void M07_103_DnsEd25519Verifier_SmallOrderIdentityKey_Rejected()
    {
        // Curve25519 identity point encoding (y = 1, sign = 0) has small order [8]A == Identity
        var smallOrderKey = new byte[32];
        smallOrderKey[0] = 0x01;

        // Expected: Small-order Curve25519 public key is rejected to prevent signature forgery.
        Assert.False(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, Rfc8032Vec1Sig, smallOrderKey));
    }

    [Fact]
    public void M07_104_DnsEd25519Verifier_TryParsePublicKeyPem_ValidAndInvalid()
    {
        byte[] spkiPrefix = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];
        var der = spkiPrefix.Concat(Rfc8032Vec1Pub).ToArray();
        string pem = $"-----BEGIN PUBLIC KEY-----\n{Convert.ToBase64String(der)}\n-----END PUBLIC KEY-----";

        // Expected: Valid RFC 8410 SPKI PEM extracts exact 32-byte key; garbage PEM returns false.
        Assert.True(DnsEd25519Verifier.TryParsePublicKeyPem(pem, out var parsed));
        Assert.True(parsed.SequenceEqual(Rfc8032Vec1Pub));
        Assert.False(DnsEd25519Verifier.TryParsePublicKeyPem("not-a-pem", out _));
    }

    [Fact]
    public void M07_105_DnsEd25519Verifier_VerifyFile_AcceptsValidAndRejectsTamperedOrMissingSig()
    {
        var dir = CreateTempDir("ed25519_file");
        try
        {
            var dataPath = Path.Combine(dir, "dns.tsv.gz");
            var sigPath = dataPath + ".sig";
            File.WriteAllBytes(dataPath, [0x72]);
            File.WriteAllBytes(sigPath, Rfc8032Vec2Sig);

            // Expected: Untampered file verifies true; 1-byte modification returns false; missing .sig returns false.
            Assert.True(DnsEd25519Verifier.VerifyFile(dataPath, sigPath, Rfc8032Vec2Pub));

            File.WriteAllBytes(dataPath, [0x73]);
            Assert.False(DnsEd25519Verifier.VerifyFile(dataPath, sigPath, Rfc8032Vec2Pub));

            File.Delete(sigPath);
            Assert.False(DnsEd25519Verifier.VerifyFile(dataPath, sigPath, Rfc8032Vec2Pub));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_106_ManifestValidator_VerifyArtifactSha256_AcceptsMatchAndRejectsTamper()
    {
        var dir = CreateTempDir("manifest_sha");
        try
        {
            var artifact = Path.Combine(dir, "model.onnx");
            byte[] content = "magen-v34-signed-model-payload"u8.ToArray();
            File.WriteAllBytes(artifact, content);
            string expectedHex = Convert.ToHexString(SHA256.HashData(content));

            // Expected: Exact SHA-256 passes (case-insensitive); 1-byte tamper fails; missing file fails.
            Assert.True(ManifestValidator.VerifyArtifactSha256(artifact, expectedHex));
            Assert.True(ManifestValidator.VerifyArtifactSha256(artifact, expectedHex.ToLowerInvariant()));

            content[0] ^= 0xFF;
            File.WriteAllBytes(artifact, content);
            Assert.False(ManifestValidator.VerifyArtifactSha256(artifact, expectedHex));
            Assert.False(ManifestValidator.VerifyArtifactSha256(Path.Combine(dir, "missing.onnx"), expectedHex));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_107_ManifestValidator_ValidateContractVersion_Accepts34AndRejectsMismatch()
    {
        var dir = CreateTempDir("manifest_ver");
        try
        {
            var okPath = Path.Combine(dir, "manifest_ok.json");
            var badPath = Path.Combine(dir, "manifest_bad.json");
            File.WriteAllText(okPath, """{"version":"3.4.2"}""");
            File.WriteAllText(badPath, """{"version":"2.9.0"}""");

            // Expected: "3.4.2" passes prefix "3.4"; "2.9.0" throws InvalidOperationException.
            var ex = Record.Exception(() => ManifestValidator.ValidateContractVersion(okPath, "3.4"));
            Assert.Null(ex);
            Assert.Throws<InvalidOperationException>(() => ManifestValidator.ValidateContractVersion(badPath, "3.4"));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_108_Phase4Envelope_AddMagenEnvelope_RegistersHardeningServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMagenEnvelope();
        using var sp = services.BuildServiceProvider();

        // Expected: DI container resolves WatchdogArbiter and DpapiMachineSecretStore, while OfflineChallengeResponseVerifier
        // is NOT registered unkeyed (Wave 21 LOW-11 / SCR-20261226-21 — must be constructed with an explicit Ed25519 public key).
        Assert.NotNull(sp.GetService<WatchdogArbiter>());
        Assert.NotNull(sp.GetService<DpapiMachineSecretStore>());
        Assert.Null(sp.GetService<OfflineChallengeResponseVerifier>());
    }

    [Fact]
    public void M07_109_LoopbackConfigApi_SessionTokenAndUnlockTokens_EnforceConstantTimeValidation()
    {
        var dir = CreateTempDir("cfg_api");
        try
        {
            var tokenPath = Path.Combine(dir, "ui-session.token");
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions()),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: tokenPath);

            var unlock = api.IssueUnlockToken();

            // Expected: Forged/empty session & unlock tokens are rejected; issued unlock token validates true.
            Assert.False(api.IsValidToken(null));
            Assert.False(api.IsValidToken("forged-token-0000"));
            Assert.True(api.IsValidUnlockToken(unlock));
            Assert.False(api.IsValidUnlockToken("forged-unlock-token"));
        }
        finally { TryDeleteDir(dir); }
    }

    [Theory]
    [InlineData("M07-110", null, 50)]
    [InlineData("M07-111", "n=120", 120)]
    [InlineData("M07-112", "n=99999", 50)]
    public void LoopbackConfigApi_ParseAuditLimit_ClampsOutOfRangeToSafeDefault(
        string testId, string? query, int expectedLimit)
    {
        Assert.False(string.IsNullOrEmpty(testId));

        // Expected: Valid n in [1..500] is honored; null or out-of-range (>500) falls back to safe default 50.
        Assert.Equal(expectedLimit, LoopbackConfigApi.ParseAuditLimit(query));
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 8: Red-Team Hardening Additions (M07-113..M07-120)
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void M07_113_LoopbackConfigApi_RejectsFailsafeOpenAndEncryptsMgc2()
    {
        var dir = CreateTempDir("cfg_mgc2");
        try
        {
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var tokenPath = Path.Combine(dir, "ui-session.token");
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: tokenPath,
                configEncryptionKey32: TestAuditKeyA);

            const string openPayload = """{"intensity":50,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"failsafe":"open"}""";
            const string closedPayload = """{"intensity":65,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"failsafe":"closed"}""";

            // Expected: failsafe="open" is strictly rejected; valid failsafe="closed" persists encrypted with "MGC2" magic header.
            Assert.False(api.ApplyConfig(openPayload).Ok);
            Assert.True(api.ApplyConfig(closedPayload).Ok);

            var rawBytes = File.ReadAllBytes(cfgPath);
            Assert.True(rawBytes.Length > 32);
            Assert.Equal("MGC2", Encoding.ASCII.GetString(rawBytes, 0, 4));

            using var loaded = JsonDocument.Parse(api.LoadConfigJson());
            Assert.Equal(65, loaded.RootElement.GetProperty("intensity").GetInt32());
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_114_LoopbackConfigApi_Mgc2CiphertextTamper_EnforcesTamperFallbackIntensity100()
    {
        var dir = CreateTempDir("cfg_tamper");
        try
        {
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var tokenPath = Path.Combine(dir, "ui-session.token");
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: tokenPath,
                configEncryptionKey32: TestAuditKeyA);

            const string closedPayload = """{"intensity":30,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":256},"failsafe":"closed"}""";
            Assert.True(api.ApplyConfig(closedPayload).Ok);

            // Flip 1 byte in GCM ciphertext
            var raw = File.ReadAllBytes(cfgPath);
            raw[^1] ^= 0xFF;
            File.WriteAllBytes(cfgPath, raw);

            // Expected: AES-256-GCM auth failure enforces TamperFallback (intensity=100, failsafe=closed) and records TAMPER audit entry.
            using var loaded = JsonDocument.Parse(api.LoadConfigJson());
            Assert.Equal(100, loaded.RootElement.GetProperty("intensity").GetInt32());
            Assert.Equal("closed", loaded.RootElement.GetProperty("failsafe").GetString());
            Assert.Contains(api.AuditChain.GetRecent(10), static e => e.Category == "TAMPER" && e.Action == "gcm-auth-failed");
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_115_LoopbackConfigApi_PlaintextDowngradeAndPostInitDelete_EnforceIntensity100()
    {
        var dir = CreateTempDir("cfg_downgrade");
        try
        {
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var tokenPath = Path.Combine(dir, "ui-session.token");
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false);
            store.SavePassword("AdminSecret#2026");

            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: tokenPath,
                secretStore: store,
                configEncryptionKey32: TestAuditKeyA);

            // 1. Plaintext downgrade attack: attacker overwrites encrypted file with intensity=0 JSON
            File.WriteAllText(cfgPath, """{"intensity":0,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed"}""");
            using (var downgraded = JsonDocument.Parse(api.LoadConfigJson()))
            {
                // Expected: Plaintext downgrade is rejected with TamperFallback Intensity=100.
                Assert.Equal(100, downgraded.RootElement.GetProperty("intensity").GetInt32());
            }

            // 2. Post-init deletion attack: attacker deletes dynamic-filtering.json
            File.Delete(cfgPath);
            using (var deleted = JsonDocument.Parse(api.LoadConfigJson()))
            {
                // Expected: Post-init config deletion enforces TamperFallback Intensity=100 and logs TAMPER audit entry.
                Assert.Equal(100, deleted.RootElement.GetProperty("intensity").GetInt32());
            }
            Assert.Contains(api.AuditChain.GetRecent(10), static e => e.Category == "TAMPER" && e.Action == "config-deleted");
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_116_LoopbackConfigApi_RequiresPasswordUnlock_DetectsPolicyRelaxationOnly()
    {
        var dir = CreateTempDir("cfg_relax");
        try
        {
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var tokenPath = Path.Combine(dir, "ui-session.token");
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: tokenPath,
                configEncryptionKey32: TestAuditKeyA);

            const string baseline = """{"intensity":60,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed","whitelist":["safe.org"],"blacklist":["bad.org"]}""";
            Assert.True(api.ApplyConfig(baseline).Ok);

            const string tightened = """{"intensity":80,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed","whitelist":["safe.org"],"blacklist":["bad.org","worse.org"]}""";
            const string loweredIntensity = """{"intensity":40,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed","whitelist":["safe.org"],"blacklist":["bad.org"]}""";
            const string addedWhitelist = """{"intensity":60,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed","whitelist":["safe.org","bypass.org"],"blacklist":["bad.org"]}""";
            const string removedBlacklist = """{"intensity":60,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed","whitelist":["safe.org"],"blacklist":[]}""";

            // Expected: Tightening requires no unlock; lowering intensity, adding whitelist, or removing blacklist all require password unlock.
            Assert.False(api.RequiresPasswordUnlock(tightened));
            Assert.True(api.RequiresPasswordUnlock(loweredIntensity));
            Assert.True(api.RequiresPasswordUnlock(addedWhitelist));
            Assert.True(api.RequiresPasswordUnlock(removedBlacklist));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_117_SecretStore_CorruptedLockoutFile_FailsSafeWithCooldown()
    {
        var dir = CreateTempDir("secret_corrupt_lockout");
        try
        {
            var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
            var store = new DpapiMachineSecretStore(dir, IdentityProtect, IdentityProtect, applyAcl: false, clock: () => now);
            store.SavePassword("MasterSecret#99");

            // Attacker corrupts uninstall.lockout.bin trying to wipe brute-force counter
            File.WriteAllText(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName), "{corrupt-json!!!");

            // Expected: Corrupted lockout state fails safe with an active cooldown (IsLockedOut=true) and rejects VerifyPassword.
            Assert.True(store.IsLockedOut(out var remaining));
            Assert.True(remaining > TimeSpan.Zero);
            Assert.False(store.VerifyPassword("MasterSecret#99"));
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    public void M07_118_RsaRecoveryVerifier_FiveFailedAttemptsBurnChallengeAndExpiryRejects()
    {
        using var rsa = RSA.Create(2048);
        using var attackerRsa = RSA.Create(2048);
        var now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem(), clock: () => now);
        var emailHash = DpapiMachineSecretStore.HashEmailHex("trustee@example.com");

        // 1. Five bad signatures exhaust MaxAttemptsPerChallenge and burn the challenge permanently
        var cBurn = verifier.IssueChallenge(emailHash);
        var validSigBurn = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(cBurn), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var badSig = Convert.ToBase64String(attackerRsa.SignData(Encoding.UTF8.GetBytes(cBurn), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        for (int i = 0; i < RsaRecoveryChallengeVerifier.MaxAttemptsPerChallenge; i++)
            Assert.False(verifier.VerifySignedResetToken(cBurn, badSig, emailHash));

        // Expected: After 5 failed attempts, even the real RSA-2048 signature is rejected; expired challenge also fails closed.
        Assert.False(verifier.VerifySignedResetToken(cBurn, validSigBurn, emailHash));

        // 2. Expiry enforcement
        var cExp = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(5));
        var validSigExp = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(cExp), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        now = now.AddMinutes(6);
        Assert.False(verifier.VerifySignedResetToken(cExp, validSigExp, emailHash));
    }

    [Fact]
    public void M07_119_DnsEd25519Verifier_NonCanonicalScalarSGreaterOrEqualL_Rejected()
    {
        var malleableSig = (byte[])Rfc8032Vec1Sig.Clone();
        // Set upper 32 bytes (scalar S) to all 0xFF, strictly >= group order L
        for (int i = 32; i < 64; i++)
            malleableSig[i] = 0xFF;

        // Expected: Non-canonical scalar S >= L is rejected per RFC 8032 strict verification.
        Assert.False(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, malleableSig, Rfc8032Vec1Pub));
    }

    [Fact]
    public void M07_120_ManifestValidator_MissingFileOrMissingVersionField_ThrowsFailFast()
    {
        var dir = CreateTempDir("manifest_missing");
        try
        {
            var missingPath = Path.Combine(dir, "does-not-exist.json");
            var noVerPath = Path.Combine(dir, "no-version.json");
            File.WriteAllText(noVerPath, """{"artifacts":[]}""");

            // Expected: Missing manifest file or missing "version" property throws fail-fast instead of silently allowing load.
            Assert.Throws<FileNotFoundException>(() => ManifestValidator.ValidateContractVersion(missingPath, "3.4"));
            Assert.ThrowsAny<Exception>(() => ManifestValidator.ValidateContractVersion(noVerPath, "3.4"));
        }
        finally { TryDeleteDir(dir); }
    }
}
