using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave01;

/// <summary>
/// Wave 01 — Round-3 Red-Team Deep Re-Audit &amp; Adversarial Hardening Suite.
/// Covers every P0/P1 finding caught by the 4-agent parallel re-audit (Defender, Red-Team Prosecutor,
/// Lanes A+B Test Auditor, Lanes C+D Test Auditor):
/// - CRIT-03 Win32 pipe path prefix (`\\.\pipe\...`)
/// - CRIT-04 Watchdog fail-closed on null key, lease nonce anti-replay, lease file purge on ACK failure,
///   manually forged HMAC >120s window, exact clock-skew &amp; expiry boundaries
/// - HIGH-16 Audit chain corrupt .head HMAC non-clobber, main log deletion with .head intact,
///   500-entry rollover + post-rollover truncation, pipe field smuggling, real IHostedService DI wiring
/// - HIGH-18 SDDL garbage between ACEs, extra AD RIDs (-500/-516/-518/-520), strict numeric domain SID
/// - CRIT-01 / HIGH-15 / HIGH-21a HTTP PUT /api/config end-to-end, cross-port same-site cookie CSRF block,
///   shared lockout across /api/auth/session-token &amp; /api/auth/unlock, DnsRefreshIntervalHours bounds,
///   MGC2 magic/nonce/tag/truncation tamper, DPAPI CryptographicException fail-closed
/// - CRIT-02 / HIGH-19 / HIGH-22 CLI password smuggling variants, EncodeMsgPackString str32 boundaries,
///   clock-rollback lockout, corrupt lockout file, 3600s backoff cap, concurrent commit/rollback race,
///   2PC TTL expiry &amp; invalid cross-transitions, ReadMaskedPassword control-char &amp; Hebrew Unicode.
/// </summary>
public sealed class Wave01_RedTeam_HardeningAndAdversarialTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_w01_rt_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static DpapiMachineSecretStore CreateTestStore(
        string dir,
        Func<DateTimeOffset>? clock = null,
        Func<byte[], DataProtectionScope, byte[]>? unprotect = null)
        => new(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: unprotect ?? ((d, _) => (byte[])d.Clone()),
            applyAcl: false,
            clock: clock);

    private static int GetFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        for (int attempt = 0; attempt < 25; attempt++)
        {
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port);
                break;
            }
            catch (SocketException) when (attempt < 24)
            {
                await Task.Delay(50);
            }
        }
        await using var stream = client.GetStream();
        var bytes = Encoding.UTF8.GetBytes(rawRequest);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();
        using var ms = new MemoryStream();
        var buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            while (true)
            {
                int n = await stream.ReadAsync(buf, cts.Token);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
            }
        }
        catch (OperationCanceledException) { }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    // ── 1. CRIT-03: Win32 CreateNamedPipeW Path Prefix ─────────────────────────

    [Theory]
    [InlineData("MagenCommandPipe", @"\\.\pipe\MagenCommandPipe")]
    [InlineData("MagenAuditPipe", @"\\.\pipe\MagenAuditPipe")]
    [InlineData("MagenHeartbeatPipe", @"\\.\pipe\MagenHeartbeatPipe")]
    [InlineData("MagenWatchdogControlPipe", @"\\.\pipe\MagenWatchdogControlPipe")]
    [InlineData(@"\\.\pipe\MagenCommandPipe", @"\\.\pipe\MagenCommandPipe")]
    [InlineData("  MagenCustomPipe  ", @"\\.\pipe\MagenCustomPipe")]
    public void Crit03_BuildWindowsPipePath_AlwaysProducesValidWin32Prefix(string input, string expected)
    {
        var actual = SecuredNamedPipeFactory.BuildWindowsPipePath(input);
        Assert.Equal(expected, actual);
        Assert.StartsWith(@"\\.\pipe\", actual, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\\.\pipe\\", actual, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Crit03_BuildWindowsPipePath_RejectsEmptyName(string invalid)
    {
        Assert.ThrowsAny<ArgumentException>(() => SecuredNamedPipeFactory.BuildWindowsPipePath(invalid));
    }

    // ── 2. CRIT-04: Watchdog Fail-Closed, Anti-Replay, Lease Purge & Boundaries ─

    [Fact]
    public void Crit04_WatchdogControlCommand_FailsClosedWhenSecretStoreIsNull()
    {
        var arbiter = new WatchdogArbiter();
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: null);
        var now = DateTimeOffset.UtcNow;

        var resp = wd.HandleControlCommand("ENTER_UPGRADE_WINDOW|120|forged-token", now);

        Assert.Equal("ERR|KEY_UNAVAILABLE", resp);
        Assert.False(arbiter.IsInUpgradeWindow(now));
    }

    [Fact]
    public void Crit04_WatchdogControlCommand_RejectsReplayedValidLeaseNonce()
    {
        var dir = CreateTempDir("wd_replay");
        try
        {
            var store = CreateTestStore(dir);
            var key = store.TryGetOrCreateAuditHmacKey32()!;
            var arbiter = new WatchdogArbiter();
            var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: arbiter, secrets: store);
            var now = DateTimeOffset.UtcNow;

            var lease1 = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(60));
            var r1 = wd.HandleControlCommand($"ENTER_UPGRADE_WINDOW|60|{lease1}", now);
            Assert.StartsWith("ACK|UPGRADE_WINDOW|", r1, StringComparison.Ordinal);
            Assert.True(arbiter.IsInUpgradeWindow(now));

            // Replay exact same valid lease -> MUST be rejected
            var r2 = wd.HandleControlCommand($"ENTER_UPGRADE_WINDOW|60|{lease1}", now.AddSeconds(5));
            Assert.Equal("ERR|REPLAYED_LEASE", r2);

            // Fresh lease with new nonce -> accepted
            var lease2 = WatchdogUpgradeLease.CreateSignedLease(key, now.AddSeconds(6), TimeSpan.FromSeconds(60));
            var r3 = wd.HandleControlCommand($"ENTER_UPGRADE_WINDOW|60|{lease2}", now.AddSeconds(6));
            Assert.StartsWith("ACK|UPGRADE_WINDOW|", r3, StringComparison.Ordinal);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Crit04_PrepareUpgrade_WatchdogAckFailure_PurgesLeaseFileAndPreventsDiskHydration()
    {
        var dir = CreateTempDir("wd_purge");
        try
        {
            var store = CreateTestStore(dir);
            store.SavePassword("StrongUpgradePass!2026");
            var arbiter = new WatchdogArbiter();
            var listener = new IpcCommandListener(
                owner: null!,
                wfp: null!,
                lifetime: null!,
                logger: NullLogger<IpcCommandListener>.Instance,
                secrets: store,
                arbiter: arbiter,
                watchdogUpgradeNotifier: (_, _, _) => Task.FromResult(false),
                upgradeLeaseDirectory: dir);

            var resp = await listener.DispatchAsync(
                new CommandFrame { Op = "PREPARE_UPGRADE", Password = "StrongUpgradePass!2026" },
                CancellationToken.None);
            Assert.False(resp.Ok);
            Assert.Equal("ERR|WATCHDOG_ACK_FAILED", resp.Detail);
            Assert.False(arbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));

            // Lease file must have been purged on ACK failure so Watchdog cannot hydrate it from disk
            var leasePath = Path.Combine(dir, Constants.WatchdogUpgradeLeaseFileName);
            Assert.False(File.Exists(leasePath));

            var wdArbiter = new WatchdogArbiter();
            var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance, arbiter: wdArbiter, secrets: store);
            Assert.False(wd.TryHydrateUpgradeLeaseFromDisk(DateTimeOffset.UtcNow));
            Assert.False(wdArbiter.IsInUpgradeWindow(DateTimeOffset.UtcNow));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Crit04_WatchdogUpgradeLease_RejectsManuallyForgedValidHmacOver120Seconds()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var issued = DateTimeOffset.UtcNow;
        var expires = issued.AddSeconds(121);
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var body = $"v1|{issued.UtcTicks}|{expires.UtcTicks}|{nonce}";
        var mac = Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body))).ToLowerInvariant();
        var forged = $"{body}|{mac}";

        Assert.False(WatchdogUpgradeLease.TryVerifyLease(forged, key, issued, out _));
    }

    [Fact]
    public void Crit04_WatchdogUpgradeLease_ExactClockSkewExpiryAndVersionPrefixBoundaries()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var issued = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var lease = WatchdogUpgradeLease.CreateSignedLease(key, issued, TimeSpan.FromSeconds(120));
        var expires = issued.AddSeconds(120);

        Assert.True(WatchdogUpgradeLease.TryVerifyLease(lease, key, issued.AddSeconds(-30), out _));
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(lease, key, issued.AddSeconds(-31), out _));
        Assert.True(WatchdogUpgradeLease.TryVerifyLease(lease, key, expires.AddTicks(-1), out _));
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(lease, key, expires, out _));

        // Version prefix tamper ("v2|...")
        var badVersion = "v2" + lease[2..];
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(badVersion, key, issued, out _));
    }

    // ── 3. HIGH-16: Audit Chain .head Non-Clobber, Rollover, Smuggling & DI ────

    [Fact]
    public void High16_AuditChain_CorruptHeadAnchorHmac_SetsDiskCorruptedAndNeverClobbersOnAppend()
    {
        var dir = CreateTempDir("audit_head");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var logPath = Path.Combine(dir, "audit-chain.jsonl");
            var headPath = logPath + ".head";

            var chain1 = new TamperEvidentAuditChain(key, logPath);
            chain1.Append("config", "apply", "intensity=50");
            chain1.Append("auth", "unlock", "ok");
            Assert.True(File.Exists(headPath));

            // Corrupt the HMAC in .head
            var headParts = File.ReadAllText(headPath, Encoding.UTF8).Trim().Split('|');
            Assert.Equal(3, headParts.Length);
            var flippedMac = (headParts[2][0] == 'a' ? 'b' : 'a') + headParts[2][1..];
            var tamperedHead = $"{headParts[0]}|{headParts[1]}|{flippedMac}";
            File.WriteAllText(headPath, tamperedHead, Encoding.UTF8);

            // Reload -> must fail verification AND must NOT clobber tampered .head on subsequent Append
            var chain2 = new TamperEvidentAuditChain(key, logPath);
            var v1 = chain2.VerifyChain();
            Assert.False(v1.Valid);
            Assert.Contains("Invalid HMAC", v1.FailureReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            chain2.Append("config", "after-tamper", "should-not-overwrite-head");
            Assert.Equal(tamperedHead, File.ReadAllText(headPath, Encoding.UTF8).Trim());
            Assert.False(chain2.VerifyChain().Valid);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void High16_AuditChain_MainLogDeletedWhileHeadExists_FailsAndDoesNotClobberOnAppend()
    {
        var dir = CreateTempDir("audit_del");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var logPath = Path.Combine(dir, "audit-chain.jsonl");
            var headPath = logPath + ".head";

            var chain1 = new TamperEvidentAuditChain(key, logPath);
            chain1.Append("config", "init", "ok");
            var origHead = File.ReadAllText(headPath, Encoding.UTF8).Trim();

            File.Delete(logPath);

            var chain2 = new TamperEvidentAuditChain(key, logPath);
            var v = chain2.VerifyChain();
            Assert.False(v.Valid);
            Assert.Contains("truncated or deleted", v.FailureReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            chain2.Append("config", "attempt", "must-not-clobber");
            Assert.Equal(origHead, File.ReadAllText(headPath, Encoding.UTF8).Trim());
            Assert.False(chain2.VerifyChain().Valid);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void High16_AuditChain_RolloverAt500Entries_RemainsValidAndDetectsPostRolloverTruncation()
    {
        var dir = CreateTempDir("audit_rollover");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var logPath = Path.Combine(dir, "audit-chain.jsonl");

            var chain1 = new TamperEvidentAuditChain(key, logPath);
            for (int i = 1; i <= 505; i++)
                chain1.Append("cat", "act", $"entry-{i}");

            var chain2 = new TamperEvidentAuditChain(key, logPath);
            var v = chain2.VerifyChain();
            Assert.True(v.Valid, v.FailureReason);
            Assert.Equal(500, v.Count);

            // Truncate one line from the rolled-over file (now 499 entries with seq > 1) -> must fail
            var lines = File.ReadAllLines(logPath, Encoding.UTF8);
            File.WriteAllLines(logPath, lines.Skip(1), Encoding.UTF8);

            var chain3 = new TamperEvidentAuditChain(key, logPath);
            Assert.False(chain3.VerifyChain().Valid);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void High16_AuditChain_PipeFieldSmuggling_ProducesDistinctHmacs()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var c1 = new TamperEvidentAuditChain(key);
        var c2 = new TamperEvidentAuditChain(key);

        var e1 = c1.Append("A|B", "C", "D");
        var e2 = c2.Append("A", "B|C", "D");

        Assert.NotEqual(e1.HmacSha256, e2.HmacSha256);
        Assert.True(c1.VerifyChain().Valid);
        Assert.True(c2.VerifyChain().Valid);
    }

    [Fact]
    public void High16_DependencyInjection_HostedAdminAuditApiSharesRealAuditChainSingleton()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        var profile = Magen.Shared.IntensityProfile.FromIntensity(50);
        var gov = new Magen.FastPath.ResourceGovernor(profile);
        services.AddSingleton(profile);
        services.AddSingleton(gov);
        services.AddSingleton(new Magen.FastPath.VisitHistoryCache(gov, profile));
        services.AddMagenCore();
        using var sp = services.BuildServiceProvider();

        Assert.Contains(services, d => d.ServiceType == typeof(IHostedService) && d.ImplementationType == typeof(AdminAuditApi));
        var hostedAudit = ActivatorUtilities.CreateInstance<AdminAuditApi>(sp);
        var singletonChain = sp.GetRequiredService<TamperEvidentAuditChain>();

        singletonChain.Append("di-test", "hosted-audit-check", "shared-instance");
        var json = hostedAudit.BuildSignedAuditJson();

        Assert.Contains("hosted-audit-check", json, StringComparison.Ordinal);
        Assert.Contains("\"valid\":true", json, StringComparison.Ordinal);
    }

    // ── 4. HIGH-18: SDDL Garbage Between ACEs, Extra AD RIDs & Numeric SID ─────

    [Theory]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)JUNK(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)TRAILING")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-300-500)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-300-516)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-300-518)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-300-520)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-abc-200-300-1001)")]
    [InlineData("D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-1001)")]
    public void High18_IsHardenedSddl_RejectsGarbageExtraDomainRidsAndMalformedCustomSids(string sddl)
    {
        Assert.False(ServiceSecurity.IsHardenedSddl(sddl));
    }

    [Fact]
    public void High18_IsHardenedSddl_AcceptsValidNumericCustomInstallerSidAfterDenies()
    {
        const string valid = "D:P(D;;WPDTDCWDWOSD;;;BA)(D;;WPDTDCWDWOSD;;;BU)(A;;FA;;;SY)(A;;WP;;;S-1-5-21-100-200-300-1001)";
        Assert.True(ServiceSecurity.IsHardenedSddl(valid));
    }

    // ── 5. CRIT-01 / HIGH-15 / HIGH-21a: Live HTTP PUT, Cross-Port CSRF & Tamper ─

    [Fact]
    public async Task Crit01_HttpPutConfig_RejectsCrossPortSameSiteCookieAndEnforcesUnlockToken()
    {
        var dir = CreateTempDir("http_put");
        try
        {
            var store = CreateTestStore(dir);
            store.SavePassword("MasterPass!2026");
            var cfgKey = RandomNumberGenerator.GetBytes(32);
            var port = GetFreeLoopbackPort();
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var audit = new TamperEvidentAuditChain(RandomNumberGenerator.GetBytes(32));

            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                secretStore: store,
                auditChain: audit,
                configEncryptionKey32: cfgKey);

            // Seed initial strict config (intensity=80)
            var strictCfg = """{"intensity":80,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"updates":{"strictZeroOutboundMode":false,"autoCheckVersionUpdates":false,"autoUpdateDnsDatabases":true,"dnsRefreshIntervalHours":24,"autoUpdateDictionariesAndModels":false}}""";
            Assert.True(api.ApplyConfig(strictCfg).Ok);

            using var cts = new CancellationTokenSource();
            await api.StartAsync(cts.Token);
            try
            {
                var relaxCfg = """{"intensity":20,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"updates":{"strictZeroOutboundMode":false,"autoCheckVersionUpdates":false,"autoUpdateDnsDatabases":true,"dnsRefreshIntervalHours":24,"autoUpdateDictionariesAndModels":false}}""";

                // 1) Cross-port same-site cookie-only PUT -> 403 Forbidden
                var crossPortReq =
                    $"PUT /api/config HTTP/1.1\r\n" +
                    $"Host: 127.0.0.1:{port}\r\n" +
                    $"Origin: http://127.0.0.1:{port}\r\n" +
                    $"Sec-Fetch-Site: same-site\r\n" +
                    $"Cookie: magen_session={api.SessionToken}\r\n" +
                    $"Content-Type: application/json\r\n" +
                    $"Content-Length: {Encoding.UTF8.GetByteCount(relaxCfg)}\r\n\r\n{relaxCfg}";
                var crossPortResp = await SendRawHttpAsync(port, crossPortReq);
                Assert.StartsWith("HTTP/1.1 403", crossPortResp, StringComparison.Ordinal);

                // 2) Authenticated Bearer PUT relaxing intensity WITHOUT X-Magen-Unlock -> 403 requiresUnlock
                var noUnlockReq =
                    $"PUT /api/config HTTP/1.1\r\n" +
                    $"Host: 127.0.0.1:{port}\r\n" +
                    $"Authorization: Bearer {api.SessionToken}\r\n" +
                    $"Content-Type: application/json\r\n" +
                    $"Content-Length: {Encoding.UTF8.GetByteCount(relaxCfg)}\r\n\r\n{relaxCfg}";
                var noUnlockResp = await SendRawHttpAsync(port, noUnlockReq);
                Assert.StartsWith("HTTP/1.1 403", noUnlockResp, StringComparison.Ordinal);
                Assert.Contains("\"requiresUnlock\":true", noUnlockResp, StringComparison.Ordinal);

                // 3) Obtain real unlock token via POST /api/auth/unlock
                var unlockBody = """{"password":"MasterPass!2026"}""";
                var unlockReq =
                    $"POST /api/auth/unlock HTTP/1.1\r\n" +
                    $"Host: 127.0.0.1:{port}\r\n" +
                    $"Authorization: Bearer {api.SessionToken}\r\n" +
                    $"Content-Type: application/json\r\n" +
                    $"Content-Length: {Encoding.UTF8.GetByteCount(unlockBody)}\r\n\r\n{unlockBody}";
                var unlockResp = await SendRawHttpAsync(port, unlockReq);
                Assert.StartsWith("HTTP/1.1 200", unlockResp, StringComparison.Ordinal);
                var bodySplit = unlockResp.Split("\r\n\r\n", 2);
                using var unlockJson = JsonDocument.Parse(bodySplit[1]);
                var unlockToken = unlockJson.RootElement.GetProperty("unlockToken").GetString()!;
                Assert.False(string.IsNullOrWhiteSpace(unlockToken));

                // 4) Authenticated PUT with valid X-Magen-Unlock -> 200 OK
                var validPutReq =
                    $"PUT /api/config HTTP/1.1\r\n" +
                    $"Host: 127.0.0.1:{port}\r\n" +
                    $"Authorization: Bearer {api.SessionToken}\r\n" +
                    $"X-Magen-Unlock: {unlockToken}\r\n" +
                    $"Content-Type: application/json\r\n" +
                    $"Content-Length: {Encoding.UTF8.GetByteCount(relaxCfg)}\r\n\r\n{relaxCfg}";
                var validPutResp = await SendRawHttpAsync(port, validPutReq);
                Assert.StartsWith("HTTP/1.1 200", validPutResp, StringComparison.Ordinal);
                using var finalDoc = JsonDocument.Parse(api.LoadConfigJson());
                Assert.Equal(20, finalDoc.RootElement.GetProperty("intensity").GetInt32());
            }
            finally
            {
                await api.StopAsync(CancellationToken.None);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Crit01_SessionTokenAndUnlock_ShareLockoutAcrossEndpoints()
    {
        var dir = CreateTempDir("shared_lockout");
        try
        {
            var store = CreateTestStore(dir);
            store.SavePassword("MasterPass!2026");
            var port = GetFreeLoopbackPort();
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                secretStore: store,
                configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

            using var cts = new CancellationTokenSource();
            await api.StartAsync(cts.Token);
            try
            {
                var badBody = """{"password":"WrongPassword!"}""";
                for (int i = 0; i < 2; i++)
                {
                    var req = $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {badBody.Length}\r\n\r\n{badBody}";
                    var resp = await SendRawHttpAsync(port, req);
                    Assert.StartsWith("HTTP/1.1 403", resp, StringComparison.Ordinal);
                }

                // 3rd failure on /api/auth/unlock triggers shared lockout
                var req3 = $"POST /api/auth/unlock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {api.SessionToken}\r\nContent-Type: application/json\r\nContent-Length: {badBody.Length}\r\n\r\n{badBody}";
                _ = await SendRawHttpAsync(port, req3);

                // 4th attempt on /api/auth/session-token with CORRECT password must be locked out (429) and not issue Set-Cookie
                var goodBody = """{"password":"MasterPass!2026"}""";
                var req4 = $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {goodBody.Length}\r\n\r\n{goodBody}";
                var resp4 = await SendRawHttpAsync(port, req4);
                Assert.StartsWith("HTTP/1.1 429", resp4, StringComparison.Ordinal);
                Assert.DoesNotContain("Set-Cookie:", resp4, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                await api.StopAsync(CancellationToken.None);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(-1, false)]
    [InlineData(-24, false)]
    [InlineData(8761, false)]
    [InlineData(int.MaxValue, false)]
    [InlineData(1, true)]
    [InlineData(24, true)]
    [InlineData(8760, true)]
    public void High15_ApplyConfig_ValidatesDnsRefreshIntervalHoursRange(int hours, bool expectedOk)
    {
        var dir = CreateTempDir("dns_hours");
        try
        {
            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { Port = 19111, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

            var json = """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"updates":{"strictZeroOutboundMode":false,"autoCheckVersionUpdates":false,"autoUpdateDnsDatabases":true,"dnsRefreshIntervalHours":""" + hours + ""","autoUpdateDictionariesAndModels":false}}""";
            var (ok, _) = api.ApplyConfig(json);
            Assert.Equal(expectedOk, ok);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("magic", 0)]
    [InlineData("nonce", 4)]
    [InlineData("tag", 16)]
    [InlineData("truncate", 0)]
    [InlineData("truncate", 3)]
    [InlineData("truncate", 31)]
    [InlineData("truncate", 32)]
    public void High21a_Mgc2Config_DetectsTamperInMagicNonceTagAndTruncation(string mode, int param)
    {
        var dir = CreateTempDir("mgc2_tamper");
        try
        {
            var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
            var key = RandomNumberGenerator.GetBytes(32);
            var store = CreateTestStore(dir);
            store.SavePassword("MasterPass!2026");

            using var api = new LoopbackConfigApi(
                Options.Create(new ConfigApiOptions { Port = 19112, ConfigFilePath = cfgPath }),
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(dir, "ui.token"),
                secretStore: store,
                configEncryptionKey32: key);

            var cfg = """{"intensity":40,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":512},"updates":{"strictZeroOutboundMode":false,"autoCheckVersionUpdates":false,"autoUpdateDnsDatabases":true,"dnsRefreshIntervalHours":24,"autoUpdateDictionariesAndModels":false}}""";
            Assert.True(api.ApplyConfig(cfg).Ok);

            var raw = File.ReadAllBytes(cfgPath);
            if (mode == "truncate")
            {
                File.WriteAllBytes(cfgPath, raw.Take(param).ToArray());
            }
            else
            {
                raw[param] ^= 0x80;
                File.WriteAllBytes(cfgPath, raw);
            }

            using var doc = JsonDocument.Parse(api.LoadConfigJson());
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void High21a_DpapiUnwrapException_FailsClosedWithoutOverwritingKeyFile()
    {
        var dir = CreateTempDir("dpapi_err");
        try
        {
            var goodStore = CreateTestStore(dir);
            var origKey = goodStore.TryGetOrCreateConfigEncryptionKey32();
            Assert.NotNull(origKey);
            var keyFilePath = Path.Combine(dir, "config.key.bin");
            var origBytes = File.ReadAllBytes(keyFilePath);

            var failingStore = CreateTestStore(dir, unprotect: (_, _) => throw new CryptographicException("DPAPI unavailable"));
            Assert.Null(failingStore.TryGetOrCreateConfigEncryptionKey32());
            Assert.Equal(origBytes, File.ReadAllBytes(keyFilePath));
        }
        finally { Directory.Delete(dir, true); }
    }

    // ── 6. CRIT-02 / HIGH-19 / HIGH-22: CLI Smuggling, MsgPack str32 & 2PC ────

    [Theory]
    [InlineData("--password", true)]
    [InlineData("--password=secret", true)]
    [InlineData("--password:secret", true)]
    [InlineData("-password", true)]
    [InlineData("-password=secret", true)]
    [InlineData("-password:secret", true)]
    [InlineData("/password", true)]
    [InlineData("/password=secret", true)]
    [InlineData("/password:secret", true)]
    [InlineData("--pwd", true)]
    [InlineData("--pwd=secret", true)]
    [InlineData("--intensity=80", false)]
    [InlineData("--seed-install-credentials", false)]
    public void High19_IsForbiddenPasswordCliArg_BlocksAllSmugglingVariants(string arg, bool expectedForbidden)
    {
        Assert.Equal(expectedForbidden, Program.IsForbiddenPasswordCliArg(arg));
    }

    [Theory]
    [InlineData(0, 0xA0, 1)]
    [InlineData(31, 0xBF, 1)]
    [InlineData(32, 0xD9, 2)]
    [InlineData(255, 0xD9, 2)]
    [InlineData(256, 0xDA, 3)]
    [InlineData(65535, 0xDA, 3)]
    [InlineData(70000, 0xDB, 5)]
    public void Crit02_EncodeMsgPackString_EncodesAllLengthBoundariesWithoutTrailingZeros(int len, byte expectedTag, int headerBytes)
    {
        var payload = new string('x', len);
        var encoded = Program.EncodeMsgPackString(payload);

        Assert.Equal(expectedTag, encoded[0]);
        Assert.Equal(headerBytes + len, encoded.Length);
        if (len > 0)
            Assert.Equal((byte)'x', encoded[^1]); // proves zero trailing zero-byte corruption
    }

    [Fact]
    public void High22_LockoutState_ClockRollbackCorruptFileAnd3600sCap()
    {
        var dir = CreateTempDir("lockout_adv");
        try
        {
            var now = new DateTimeOffset(2026, 12, 21, 14, 0, 0, TimeSpan.Zero);
            var store = CreateTestStore(dir, clock: () => now);
            store.SavePassword("MasterPass!2026");

            // 1) Trigger 3 failures -> locked out
            for (int i = 0; i < 3; i++)
                Assert.False(store.VerifyPassword("WrongPass!1"));
            Assert.True(store.IsLockedOut(out _));

            // 2) Clock rollback by 1 hour -> must stay locked out (fail-closed)
            now = now.AddHours(-1);
            Assert.True(store.IsLockedOut(out _));
            Assert.False(store.VerifyPassword("MasterPass!2026"));

            // 3) Advance past cooldown and hammer up to 15 failures -> cap at 3600s
            now = new DateTimeOffset(2026, 12, 21, 16, 0, 0, TimeSpan.Zero);
            for (int i = 0; i < 15; i++)
            {
                now = now.AddHours(2);
                Assert.False(store.VerifyPassword("WrongPass!2"));
            }
            Assert.True(store.IsLockedOut(out var rem));
            Assert.InRange(rem.TotalSeconds, 3599, 3601);

            // 4) Corrupt lockout file while 3600s lockout active -> Wave 12 MED-22 anti-downgrade preserves 1h lockout
            var lockoutFile = Path.Combine(dir, "uninstall.lockout.bin");
            File.WriteAllBytes(lockoutFile, [0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
            Assert.True(store.IsLockedOut(out var corruptRem));
            Assert.InRange(corruptRem.TotalSeconds, 3599, 3601);

            // 5) Corrupt lockout file in fresh directory (no prior .bak shadow) -> fail-closed finite cooldown
            var freshDir = CreateTempDir("lockout_corrupt_fresh");
            try
            {
                var freshStore = CreateTestStore(freshDir, clock: () => now);
                freshStore.SavePassword("MasterPass!2026");
                File.WriteAllBytes(Path.Combine(freshDir, "uninstall.lockout.bin"), [0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
                Assert.True(freshStore.IsLockedOut(out var freshCorruptRem));
                Assert.True(freshCorruptRem.TotalSeconds > 0 && freshCorruptRem.TotalSeconds <= 60);
            }
            finally { Directory.Delete(freshDir, true); }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task High22_ConcurrentCommitAndRollback_ExactlyOneOperationWins()
    {
        var dir = CreateTempDir("2pc_race");
        try
        {
            var store = CreateTestStore(dir);
            store.SavePassword("MasterPass!2026");
            Assert.True(store.TryStageUninstallAuthorization("MasterPass!2026", out _, out var stageToken));
            Assert.NotNull(stageToken);

            var tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
                i % 2 == 0
                    ? store.TryCommitUninstallAuthorization(stageToken!)
                    : store.TryRollbackUninstallAuthorization(stageToken!))).ToArray();

            var results = await Task.WhenAll(tasks);
            Assert.Equal(1, results.Count(r => r));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Ipc2pc_StageTtlExpiration_And_InvalidCrossTransitions()
    {
        var dir = CreateTempDir("2pc_ttl");
        try
        {
            var now = new DateTimeOffset(2026, 12, 21, 15, 0, 0, TimeSpan.Zero);
            var store = CreateTestStore(dir, clock: () => now);
            var setup = store.SetupPassword("MasterPass!2026", "trustee@example.org");
            var offlineKey = setup.OfflineRecoveryKey!;

            // Stage with short 5s TTL
            Assert.True(store.TryStageUninstallAuthorization(offlineKey, out _, out var tok1, stageTtl: TimeSpan.FromSeconds(5)));
            Assert.NotNull(tok1);

            // Replay same offline key while stage active -> blocked
            Assert.False(store.TryStageUninstallAuthorization(offlineKey, out _, out _));

            // Advance past TTL -> commit fails, and offline key remains usable for a fresh stage
            now = now.AddSeconds(6);
            Assert.False(store.TryCommitUninstallAuthorization(tok1!));

            var listener = new IpcCommandListener(
                owner: null!,
                wfp: null!,
                lifetime: null!,
                logger: NullLogger<IpcCommandListener>.Instance,
                secrets: store);

            var prep = await listener.DispatchAsync(
                new CommandFrame { Op = "PREPARE_UNINSTALL", Password = offlineKey }, CancellationToken.None);
            Assert.True(prep.Ok);
            var tok2 = prep.Detail!.Split('|')[2];

            // Invalid token rejected without destroying active stage
            var badCommit = await listener.DispatchAsync(
                new CommandFrame { Op = "COMMIT_UNINSTALL", Password = tok2 + "X" }, CancellationToken.None);
            Assert.False(badCommit.Ok);
            Assert.Equal("ERR|INVALID_STAGE_TOKEN", badCommit.Detail);

            // Commit succeeds; subsequent rollback fails
            var okCommit = await listener.DispatchAsync(
                new CommandFrame { Op = "COMMIT_UNINSTALL", Password = tok2 }, CancellationToken.None);
            Assert.True(okCommit.Ok);

            var lateRollback = await listener.DispatchAsync(
                new CommandFrame { Op = "ROLLBACK_UNINSTALL", Password = tok2 }, CancellationToken.None);
            Assert.False(lateRollback.Ok);
            Assert.Equal("ERR|INVALID_STAGE_TOKEN", lateRollback.Detail);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Crit02_ReadMaskedPassword_FiltersControlCharsAndPreservesHebrewUnicode()
    {
        var keys = new Queue<ConsoleKeyInfo>(new[]
        {
            new ConsoleKeyInfo('\0', ConsoleKey.LeftArrow, false, false, false),
            new ConsoleKeyInfo('\t', ConsoleKey.Tab, false, false, false),
            new ConsoleKeyInfo('מ', ConsoleKey.M, false, false, false),
            new ConsoleKeyInfo('ג', ConsoleKey.G, false, false, false),
            new ConsoleKeyInfo('ן', ConsoleKey.N, false, false, false),
            new ConsoleKeyInfo('\x1b', ConsoleKey.Escape, false, false, false),
            new ConsoleKeyInfo('!', ConsoleKey.D1, true, false, false),
            new ConsoleKeyInfo('2', ConsoleKey.D2, false, false, false),
            new ConsoleKeyInfo('0', ConsoleKey.D0, false, false, false),
            new ConsoleKeyInfo('2', ConsoleKey.D2, false, false, false),
            new ConsoleKeyInfo('6', ConsoleKey.D6, false, false, false),
            new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false),
        });

        var result = Program.ReadMaskedPassword(
            readKey: () => keys.Dequeue(),
            readLine: () => string.Empty,
            isInputRedirected: false);

        Assert.Equal("מגן!2026", result);
    }
}
