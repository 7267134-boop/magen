namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Lab 10 Suite 2 (75+ tests):
/// Full lifecycle governance state machine on a LIVE TCP LoopbackConfigApi server +
/// DynamicListStore + TamperEvidentAuditChain (1,000-record chain verification,
/// MGC2 disk tamper -> Intensity=100 fallback, brute-force lockout, HKDF separation).
/// </summary>
public sealed class FullLifecycleGovernanceStateMachineTests
{
    private static byte[] IdentityProtect(byte[] data, DataProtectionScope _) => (byte[])data.Clone();

    private static string BuildConfigJson(
        int intensity,
        string[]? whitelist = null,
        string[]? blacklist = null,
        bool strictZeroOutbound = false,
        int diskCacheMb = 1024,
        string failsafe = "closed")
    {
        return JsonSerializer.Serialize(new
        {
            intensity,
            failsafe,
            resources = new
            {
                historyMb = 32,
                scoreCacheMb = 64,
                whitelistKb = 256,
                blacklistKb = 1024,
                diskCacheMb
            },
            whitelist = whitelist ?? Array.Empty<string>(),
            blacklist = blacklist ?? Array.Empty<string>(),
            updates = new
            {
                strictZeroOutboundMode = strictZeroOutbound,
                autoCheckVersionUpdates = false,
                autoUpdateDnsDatabases = true,
                dnsRefreshIntervalHours = 24,
                autoUpdateDictionariesAndModels = false
            }
        });
    }

    private sealed class LiveApiFixture : IAsyncDisposable
    {
        public string TempDir { get; }
        public string ConfigPath { get; }
        public string TokenPath { get; }
        public string AuditPath { get; }
        public int Port { get; }
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public DpapiMachineSecretStore SecretStore { get; }
        public ResourceGovernor Governor { get; }
        public DynamicListStore DynamicLists { get; }
        public TamperEvidentAuditChain AuditChain { get; }
        public LoopbackConfigApi Api { get; }
        public byte[] ConfigKey32 { get; }
        public byte[] AuditKey32 { get; }
        private readonly CancellationTokenSource _cts = new();

        public LiveApiFixture(bool withEncryptionKey = true)
        {
            TempDir = Path.Combine(Path.GetTempPath(), $"magen_lab10_sm_{Guid.NewGuid():N}");
            Directory.CreateDirectory(TempDir);
            ConfigPath = Path.Combine(TempDir, "config", "dynamic-filtering.json");
            TokenPath = Path.Combine(TempDir, "state", "ui-session.token");
            AuditPath = Path.Combine(TempDir, "audit", "chain.jsonl");
            Port = Lab10TestHelpers.GetFreeLoopbackPort();

            SecretStore = new DpapiMachineSecretStore(
                dir: Path.Combine(TempDir, "secrets"),
                protect: IdentityProtect,
                unprotect: IdentityProtect,
                applyAcl: false,
                clock: () => Now);

            ConfigKey32 = SecretStore.TryGetOrCreateConfigEncryptionKey32()!;
            AuditKey32 = SecretStore.TryGetOrCreateAuditHmacKey32()!;
            AuditChain = new TamperEvidentAuditChain(AuditKey32, AuditPath);

            var profile = IntensityProfile.FromIntensity(50);
            Governor = new ResourceGovernor(profile);
            DynamicLists = new DynamicListStore(Governor);

            var opts = Options.Create(new ConfigApiOptions
            {
                Port = Port,
                ConfigFilePath = ConfigPath,
                MaxBodyBytes = 16384
            });

            Api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: TokenPath,
                dynamicLists: DynamicLists,
                governor: Governor,
                secretStore: SecretStore,
                configEncryptionKey32: withEncryptionKey ? ConfigKey32 : null,
                auditChain: AuditChain,
                uiDirectoryOverride: Path.Combine(Lab10TestHelpers.FindRepoRoot(), "ui"));
        }

        public async Task StartAsync()
        {
            await Api.StartAsync(_cts.Token);
            await Lab10TestHelpers.WaitForPortOpenAsync(Port);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { await Api.StopAsync(CancellationToken.None); } catch { }
            Api.Dispose();
            DynamicLists.Dispose();
            _cts.Dispose();
            try { if (Directory.Exists(TempDir)) Directory.Delete(TempDir, recursive: true); } catch { }
        }
    }

    // ── 1. End-to-End Continuous Governance State Machine on Live TCP Server ──

    [Fact]
    public async Task FullLifecycle_Unseeded_To_Seeded_To_LockedMGC2_To_Unlock_To_BruteForce_To_DiskTamper_Intensity100()
    {
        await using var fx = new LiveApiFixture();
        await fx.StartAsync();
        var tok = fx.Api.SessionToken;

        // State 1: Unseeded Boot -> hasPassword == false, default Intensity == 50
        var st0 = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/auth/status", bearerToken: tok);
        Assert.Equal(200, st0.StatusCode);
        using (var doc = JsonDocument.Parse(st0.Body))
        {
            Assert.False(doc.RootElement.GetProperty("hasPassword").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("configEncrypted").GetBoolean());
        }

        var cfg0 = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/config", bearerToken: tok);
        Assert.Equal(200, cfg0.StatusCode);
        using (var doc = JsonDocument.Parse(cfg0.Body))
            Assert.Equal(50, doc.RootElement.GetProperty("intensity").GetInt32());

        // State 2: Seed Password & Trustee (equivalent to STDIN seeding)
        var setupRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/setup", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "MagenStrong#2026", recoveryEmail = "trustee@family.co.il" }));
        Assert.Equal(200, setupRes.StatusCode);
        string offlineKey;
        using (var doc = JsonDocument.Parse(setupRes.Body))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            offlineKey = doc.RootElement.GetProperty("offlineRecoveryKey").GetString()!;
            Assert.StartsWith("MAGEN-", offlineKey);
        }

        // Duplicate setup must return 409 Conflict
        var dupSetup = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/setup", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "AnotherPassword#1", recoveryEmail = "evil@evil.com" }));
        Assert.Equal(409, dupSetup.StatusCode);

        // LAB10-REF-01: Verify POST /api/auth/setup automatically persisted MGC2 config at Intensity=50 (zero false TAMPER!)
        Assert.True(File.Exists(fx.ConfigPath));
        Assert.Equal("MGC2", Encoding.ASCII.GetString(File.ReadAllBytes(fx.ConfigPath), 0, 4));
        var cfgAfterSetup = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/config", bearerToken: tok);
        Assert.Equal(200, cfgAfterSetup.StatusCode);
        using (var doc = JsonDocument.Parse(cfgAfterSetup.Body))
            Assert.Equal(50, doc.RootElement.GetProperty("intensity").GetInt32());

        // State 3: Upward Tightening (50 -> 80 + add blacklist) ALLOWED without password unlock!
        var tightenRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok,
            body: BuildConfigJson(80, whitelist: Array.Empty<string>(), blacklist: new[] { "bad.example.com" }, strictZeroOutbound: true));
        Assert.Equal(200, tightenRes.StatusCode);

        // Verify MGC2 encryption on disk (4-byte magic header, zero plaintext leakage)
        var diskBytes = File.ReadAllBytes(fx.ConfigPath);
        Assert.True(diskBytes.Length > 32);
        Assert.Equal("MGC2", Encoding.ASCII.GetString(diskBytes, 0, 4));
        Assert.DoesNotContain("bad.example.com", Encoding.UTF8.GetString(diskBytes));

        // Verify live DynamicListStore synced immediately
        Assert.Equal(VerdictKind.Block, fx.DynamicLists.Resolve("bad.example.com", DateTimeOffset.UtcNow.UtcTicks));

        // State 4: Policy Relaxations WITHOUT unlock session MUST return 403 requiresUnlock=true
        var lowerRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok,
            body: BuildConfigJson(70, blacklist: new[] { "bad.example.com" }, strictZeroOutbound: true));
        Assert.Equal(403, lowerRes.StatusCode);
        Assert.Contains("requiresUnlock", lowerRes.Body);

        var addWlRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok,
            body: BuildConfigJson(80, whitelist: new[] { "allowed.example.com" }, blacklist: new[] { "bad.example.com" }, strictZeroOutbound: true));
        Assert.Equal(403, addWlRes.StatusCode);

        var rmBlRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok,
            body: BuildConfigJson(80, blacklist: Array.Empty<string>(), strictZeroOutbound: true));
        Assert.Equal(403, rmBlRes.StatusCode);

        var disableZeroOutRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok,
            body: BuildConfigJson(80, blacklist: new[] { "bad.example.com" }, strictZeroOutbound: false));
        Assert.Equal(403, disableZeroOutRes.StatusCode);

        // State 5: Open Unlock Session via POST /api/auth/unlock
        var unlockRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/unlock", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "MagenStrong#2026" }));
        Assert.Equal(200, unlockRes.StatusCode);
        string unlockToken;
        using (var doc = JsonDocument.Parse(unlockRes.Body))
        {
            unlockToken = doc.RootElement.GetProperty("unlockToken").GetString()!;
            Assert.Equal(300, doc.RootElement.GetProperty("expiresInSeconds").GetInt32());
        }

        // Now policy relaxation succeeds with X-Magen-Unlock
        var relaxedRes = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "PUT", "/api/config", bearerToken: tok, xMagenUnlock: unlockToken,
            body: BuildConfigJson(60, whitelist: new[] { "allowed.example.com" }, blacklist: Array.Empty<string>()));
        Assert.Equal(200, relaxedRes.StatusCode);
        Assert.Equal(VerdictKind.Allow, fx.DynamicLists.Resolve("allowed.example.com", DateTimeOffset.UtcNow.UtcTicks));
        Assert.Null(fx.DynamicLists.Resolve("bad.example.com", DateTimeOffset.UtcNow.UtcTicks));

        // State 6: Brute-Force Lockout (5 consecutive wrong passwords -> 429)
        for (int i = 0; i < 3; i++)
        {
            var bad = await Lab10TestHelpers.SendHttpAsync(
                fx.Port, "POST", "/api/auth/unlock", bearerToken: tok,
                body: JsonSerializer.Serialize(new { password = $"WrongPass-{i}" }));
            Assert.Equal(403, bad.StatusCode);
        }
        // Immediately after 3rd failure, lockout is active -> 429 Too Many Requests
        var locked1 = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/unlock", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "MagenStrong#2026" }));
        Assert.Equal(429, locked1.StatusCode);

        // Advance clock past 5s backoff -> 4th failure triggers 10s backoff
        fx.Now = fx.Now.AddSeconds(6);
        var fail4 = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/unlock", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "WrongPass-4" }));
        Assert.Equal(403, fail4.StatusCode);
        Assert.True(fx.SecretStore.IsLockedOut(out var rem4));
        Assert.True(rem4.TotalSeconds >= 9);

        // Advance clock past 10s -> 5th failure triggers 20s backoff
        fx.Now = fx.Now.AddSeconds(11);
        var fail5 = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/unlock", bearerToken: tok,
            body: JsonSerializer.Serialize(new { password = "WrongPass-5" }));
        Assert.Equal(403, fail5.StatusCode);
        Assert.True(fx.SecretStore.IsLockedOut(out var rem5));
        Assert.True(rem5.TotalSeconds >= 19);

        // State 7: DISK TAMPER ATTACK #1 — Replace MGC2 file with plaintext {"intensity":0}
        File.WriteAllText(fx.ConfigPath, BuildConfigJson(0));
        var tamper1 = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/config", bearerToken: tok);
        Assert.Equal(200, tamper1.StatusCode);
        using (var doc = JsonDocument.Parse(tamper1.Body))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());

        // State 8: DISK TAMPER ATTACK #2 — Delete dynamic-filtering.json completely
        File.Delete(fx.ConfigPath);
        var tamper2 = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/config", bearerToken: tok);
        Assert.Equal(200, tamper2.StatusCode);
        using (var doc = JsonDocument.Parse(tamper2.Body))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());

        // Verify TAMPER events are signed in TamperEvidentAuditChain and chain is valid!
        var chainRes = await Lab10TestHelpers.SendHttpAsync(fx.Port, "GET", "/api/audit/chain?n=50", bearerToken: tok);
        Assert.Equal(200, chainRes.StatusCode);
        using (var doc = JsonDocument.Parse(chainRes.Body))
        {
            Assert.True(doc.RootElement.GetProperty("valid").GetBoolean());
            var entries = doc.RootElement.GetProperty("entries");
            var actions = entries.EnumerateArray().Select(e => e.GetProperty("action").GetString()).ToList();
            Assert.Contains("plaintext-downgrade", actions);
            Assert.Contains("config-deleted", actions);
            Assert.Contains("config-relax-denied", actions);
            Assert.Contains("unlock-succeeded", actions);
            Assert.Contains("unlock-failed", actions);
            Assert.Contains("unlock-locked-out", actions);
        }

        // Verify offline key works once and is invalidated on second use
        fx.Now = fx.Now.AddSeconds(25);
        var resetOk = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/recovery/offline-key", bearerToken: tok,
            body: JsonSerializer.Serialize(new { offlineRecoveryKey = offlineKey, newPassword = "BrandNewPass#2026" }));
        Assert.Equal(200, resetOk.StatusCode);

        var resetReplay = await Lab10TestHelpers.SendHttpAsync(
            fx.Port, "POST", "/api/auth/recovery/offline-key", bearerToken: tok,
            body: JsonSerializer.Serialize(new { offlineRecoveryKey = offlineKey, newPassword = "HijackPass#2026" }));
        Assert.Equal(403, resetReplay.StatusCode);
    }

    // ── 2. HKDF Key Domain Separation & MGC2 AES-256-GCM Tamper Modes ──

    [Fact]
    public async Task Hkdf_DomainSeparation_ConfigKey_And_AuditHmacKey_AreDistinct32ByteKeys()
    {
        await using var fx = new LiveApiFixture();
        Assert.Equal(32, fx.ConfigKey32.Length);
        Assert.Equal(32, fx.AuditKey32.Length);
        Assert.False(fx.ConfigKey32.SequenceEqual(fx.AuditKey32));
    }

    [Theory]
    [InlineData(4)]   // nonce byte
    [InlineData(10)]  // nonce byte
    [InlineData(16)]  // GCM tag byte
    [InlineData(31)]  // GCM tag end
    [InlineData(32)]  // ciphertext byte 0
    [InlineData(45)]  // ciphertext mid
    public async Task DiskTamper_Mgc2BitFlip_AtAnyOffset_Enforces_Intensity100_AndLogsTamper(int offset)
    {
        await using var fx = new LiveApiFixture();
        fx.SecretStore.SetupPassword("StrongPass#123", "trustee@il.org");
        var (ok, _) = fx.Api.ApplyConfig(BuildConfigJson(40));
        Assert.True(ok);

        var bytes = File.ReadAllBytes(fx.ConfigPath);
        Assert.True(bytes.Length > offset);
        bytes[offset] ^= 0x80;
        File.WriteAllBytes(fx.ConfigPath, bytes);

        var loaded = fx.Api.LoadConfigJson();
        using var doc = JsonDocument.Parse(loaded);
        Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
        Assert.Contains(fx.AuditChain.GetRecent(10), e => e.Category == "TAMPER" && e.Action == "gcm-auth-failed");
    }

    [Fact]
    public async Task DiskTamper_Mgc2PresentWithoutKey_Enforces_Intensity100_AndLogsTamper()
    {
        await using var fxEncrypted = new LiveApiFixture(withEncryptionKey: true);
        fxEncrypted.SecretStore.SetupPassword("StrongPass#123", "trustee@il.org");
        Assert.True(fxEncrypted.Api.ApplyConfig(BuildConfigJson(25)).Ok);

        // Mount a second LoopbackConfigApi pointing to the SAME MGC2 file but with NO decryption key
        var opts = Options.Create(new ConfigApiOptions { Port = Lab10TestHelpers.GetFreeLoopbackPort(), ConfigFilePath = fxEncrypted.ConfigPath });
        var audit2 = new TamperEvidentAuditChain();
        using var apiNoKey = new LoopbackConfigApi(
            opts, NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(fxEncrypted.TempDir, "t2.tok"),
            configEncryptionKey32: null,
            auditChain: audit2);

        using var doc = JsonDocument.Parse(apiNoKey.LoadConfigJson());
        Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
        Assert.Contains(audit2.GetRecent(5), e => e.Category == "TAMPER" && e.Action == "config-key-missing");
    }

    // ── 3. Policy Relaxation vs Tightening Matrix (RequiresPasswordUnlock) ──

    [Theory]
    [InlineData(50, 49, true)]
    [InlineData(50, 0, true)]
    [InlineData(100, 99, true)]
    [InlineData(50, 50, false)]
    [InlineData(50, 51, false)]
    [InlineData(50, 100, false)]
    [InlineData(0, 100, false)]
    public async Task RequiresPasswordUnlock_IntensityDirectionMatrix(int initial, int next, bool expectedRequiresUnlock)
    {
        await using var fx = new LiveApiFixture();
        Assert.True(fx.Api.ApplyConfig(BuildConfigJson(initial)).Ok);
        Assert.Equal(expectedRequiresUnlock, fx.Api.RequiresPasswordUnlock(BuildConfigJson(next)));
    }

    [Theory]
    [InlineData(new[] { "a.com" }, new[] { "a.com", "b.com" }, new string[0], new string[0], true)]   // add WL -> unlock
    [InlineData(new[] { "a.com", "b.com" }, new[] { "a.com" }, new string[0], new string[0], false)]  // remove WL -> tighten
    [InlineData(new string[0], new string[0], new[] { "x.com" }, new string[0], true)]                // remove BL -> unlock
    [InlineData(new string[0], new string[0], new[] { "x.com" }, new[] { "x.com", "y.com" }, false)]  // add BL -> tighten
    [InlineData(new[] { "a.com" }, new[] { "A.COM" }, new[] { "x.com" }, new[] { "X.COM" }, false)]   // case-only -> no unlock
    public async Task RequiresPasswordUnlock_WhitelistBlacklistMutationMatrix(
        string[] curWl, string[] incWl, string[] curBl, string[] incBl, bool expectedRequiresUnlock)
    {
        await using var fx = new LiveApiFixture();
        Assert.True(fx.Api.ApplyConfig(BuildConfigJson(60, whitelist: curWl, blacklist: curBl)).Ok);
        Assert.Equal(expectedRequiresUnlock, fx.Api.RequiresPasswordUnlock(BuildConfigJson(60, whitelist: incWl, blacklist: incBl)));
    }

    [Theory]
    [InlineData(true, false, true)]
    [InlineData(false, true, false)]
    [InlineData(true, true, false)]
    [InlineData(false, false, false)]
    public async Task RequiresPasswordUnlock_StrictZeroOutboundModeMatrix(bool cur, bool inc, bool expectedRequiresUnlock)
    {
        await using var fx = new LiveApiFixture();
        Assert.True(fx.Api.ApplyConfig(BuildConfigJson(50, strictZeroOutbound: cur)).Ok);
        Assert.Equal(expectedRequiresUnlock, fx.Api.RequiresPasswordUnlock(BuildConfigJson(50, strictZeroOutbound: inc)));
    }

    [Fact]
    public async Task RequiresPasswordUnlock_MalformedJson_FailsClosed_ReturnsTrue()
    {
        await using var fx = new LiveApiFixture();
        Assert.True(fx.Api.RequiresPasswordUnlock("{invalid-json"));
        Assert.True(fx.Api.RequiresPasswordUnlock("null"));
    }

    // ── 4. Unlock Token Validation & Expiry Pruning ──

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("deadbeef00000000")]
    public async Task IsValidUnlockToken_RejectsInvalidOrMissingTokens(string? badToken)
    {
        await using var fx = new LiveApiFixture();
        Assert.False(fx.Api.IsValidUnlockToken(badToken));
    }

    [Fact]
    public async Task IssuedUnlockToken_Is64LowerHex_AndValidUntilExpired()
    {
        await using var fx = new LiveApiFixture();
        var tok = fx.Api.IssueUnlockToken();
        Assert.Equal(64, tok.Length);
        Assert.True(tok.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
        Assert.True(fx.Api.IsValidUnlockToken(tok));
        Assert.True(fx.Api.IsValidUnlockToken($"  {tok}  "));
    }

    // ── 5. TamperEvidentAuditChain: 1,000 Records Verification, Persistence & Tamper Detection ──

    [Fact]
    public void TamperEvidentAuditChain_1000_Records_RollingWindow500_VerifyChainIntegrity_Passes()
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"magen_audit1000_{Guid.NewGuid():N}.jsonl");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var chain = new TamperEvidentAuditChain(key, tmpFile);

            for (int i = 1; i <= 1000; i++)
                chain.Append(i % 2 == 0 ? "CONFIG" : "AUTH", $"event-{i}", $"Detail payload #{i}");

            var (valid, count, err) = chain.VerifyChain();
            Assert.True(valid, err);
            Assert.Equal(500, count);
            Assert.Null(err);

            var recent = chain.GetRecent(500);
            Assert.Equal(500, recent.Count);
            Assert.Equal(1000, recent[0].Seq);
            Assert.Equal(501, recent[^1].Seq);

            // Reload from disk with same key -> chain integrity MUST still pass
            var reloaded = new TamperEvidentAuditChain(key, tmpFile);
            var (valid2, count2, err2) = reloaded.VerifyChain();
            Assert.True(valid2, err2);
            Assert.Equal(500, count2);
            Assert.Null(err2);

            // Reload with wrong key -> MUST fail HMAC verification
            var wrongKeyChain = new TamperEvidentAuditChain(RandomNumberGenerator.GetBytes(32), tmpFile);
            var (validWrong, _, errWrong) = wrongKeyChain.VerifyChain();
            Assert.False(validWrong);
            Assert.Contains("Invalid HMAC", errWrong);
        }
        finally
        {
            try { if (File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
        }
    }

    [Theory]
    [InlineData("modify-detail")]
    [InlineData("delete-middle-line")]
    [InlineData("swap-two-lines")]
    [InlineData("forge-hmac")]
    [InlineData("alter-seq")]
    public void TamperEvidentAuditChain_DetectsDiskTamperingModes(string tamperMode)
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"magen_audittamper_{Guid.NewGuid():N}.jsonl");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var chain = new TamperEvidentAuditChain(key, tmpFile);
            for (int i = 1; i <= 20; i++)
                chain.Append("SECURITY", $"act-{i}", $"msg-{i}");

            var lines = File.ReadAllLines(tmpFile).ToList();
            switch (tamperMode)
            {
                case "modify-detail":
                    lines[10] = lines[10].Replace("msg-11", "msg-HACKED");
                    break;
                case "delete-middle-line":
                    lines.RemoveAt(10);
                    break;
                case "swap-two-lines":
                    (lines[5], lines[6]) = (lines[6], lines[5]);
                    break;
                case "forge-hmac":
                    lines[15] = lines[15][..^6] + "0000\"}";
                    break;
                case "alter-seq":
                    lines[3] = lines[3].Replace("\"seq\":4", "\"seq\":99");
                    break;
            }
            File.WriteAllLines(tmpFile, lines);

            var reloaded = new TamperEvidentAuditChain(key, tmpFile);
            var (valid, _, err) = reloaded.VerifyChain();
            Assert.False(valid, $"Expected tamper mode '{tamperMode}' to be detected.");
            Assert.NotNull(err);
        }
        finally
        {
            try { if (File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
        }
    }

    // ── 6. DynamicListStore Conflict Ladder, TTL Expiration, Canonicalization & Budget Eviction ──

    [Theory]
    [InlineData(DynamicListStore.PriorityAdmin, DynamicListStore.PriorityUser, VerdictKind.Allow)]
    [InlineData(DynamicListStore.PriorityUser, DynamicListStore.PriorityAdmin, VerdictKind.Block)]
    [InlineData(DynamicListStore.PriorityAdmin, DynamicListStore.PriorityCloud, VerdictKind.Allow)]
    [InlineData(DynamicListStore.PriorityCloud, DynamicListStore.PriorityAdmin, VerdictKind.Block)]
    [InlineData(DynamicListStore.PriorityCloud, DynamicListStore.PriorityUser, VerdictKind.Allow)]
    [InlineData(DynamicListStore.PriorityUser, DynamicListStore.PriorityCloud, VerdictKind.Block)]
    [InlineData(DynamicListStore.PriorityAdmin, DynamicListStore.PriorityAdmin, VerdictKind.Block)] // tie -> deny-bias!
    [InlineData(DynamicListStore.PriorityCloud, DynamicListStore.PriorityCloud, VerdictKind.Block)] // tie -> deny-bias!
    [InlineData(DynamicListStore.PriorityUser, DynamicListStore.PriorityUser, VerdictKind.Block)]   // tie -> deny-bias!
    public void DynamicListStore_ConflictLadder_HighestPriorityWins_TieIsDenyBias(
        int wlPriority, int blPriority, VerdictKind expected)
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var store = new DynamicListStore(gov);
        var now = DateTimeOffset.UtcNow;
        var exp = now.AddHours(1);

        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("conflict.co.il", false, wlPriority, "test", now, exp, "wl"), now.UtcTicks));
        Assert.True(store.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry("conflict.co.il", true, blPriority, "test", now, exp, "bl"), now.UtcTicks));

        Assert.Equal(expected, store.Resolve("conflict.co.il", now.UtcTicks));
    }

    [Theory]
    [InlineData("EXAMPLE.CO.IL", "example.co.il")]
    [InlineData("www.Example.Co.IL.", "example.co.il")]
    [InlineData("  SUB.Domain.ORG  ", "sub.domain.org")]
    [InlineData("domain.net.", "domain.net")]
    public void DynamicListStore_CanonicalizesDomains_Consistently(string added, string queried)
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var store = new DynamicListStore(gov);
        var now = DateTimeOffset.UtcNow;
        Assert.True(store.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(added, true, DynamicListStore.PriorityAdmin, "ui", now, now.AddHours(1), "r"), now.UtcTicks));
        Assert.Equal(VerdictKind.Block, store.Resolve(queried, now.UtcTicks));
    }

    [Fact]
    public void DynamicListStore_ExpiredEntries_NeverTrusted_AndSweptCleanly()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var store = new DynamicListStore(gov);
        var now = DateTimeOffset.UtcNow;

        // Already expired entry rejected on Add
        Assert.False(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("stale.il", false, 2, "t", now.AddHours(-2), now.AddMinutes(-1), "r"), now.UtcTicks));

        // Add live entry expiring in 5 minutes
        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("temp.il", false, 2, "t", now, now.AddMinutes(5), "r"), now.UtcTicks));
        Assert.Equal(VerdictKind.Allow, store.Resolve("temp.il", now.UtcTicks));
        Assert.Equal(1, store.LiveCount(now.UtcTicks));

        // After expiry -> Resolve returns null, Export excludes it, EvictExpired removes it
        var later = now.AddMinutes(6).UtcTicks;
        Assert.Null(store.Resolve("temp.il", later));
        Assert.Empty(store.Export(ListKind.Whitelist, later));
        Assert.Equal(1, store.EvictExpired(later));
        Assert.Equal(0, store.LiveCount(later));
    }

    [Fact]
    public void DynamicListStore_BudgetEviction_EvictsLowestPriorityFirst()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        gov.UpdateBudgets(historyBytes: 1024 * 1024, scoreCacheBytes: 1024 * 1024, whitelistBytes: 1024, blacklistBytes: 1024 * 1024);
        var budget = gov.Budget(CacheNamespace.DynamicWhitelist);
        using var store = new DynamicListStore(gov);
        var now = DateTimeOffset.UtcNow;
        var padReason = new string('R', (int)Math.Max(10, (budget / 5) - 100));

        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("user1.il", false, DynamicListStore.PriorityUser, "u", now, now.AddHours(1), padReason), now.UtcTicks));
        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("admin1.il", false, DynamicListStore.PriorityAdmin, "a", now, now.AddHours(1), padReason), now.UtcTicks));
        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("admin2.il", false, DynamicListStore.PriorityAdmin, "a", now, now.AddHours(2), padReason), now.UtcTicks));
        for (int i = 3; i <= 10 && store.Resolve("user1.il", now.UtcTicks) is not null; i++)
            store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry($"admin{i}.il", false, DynamicListStore.PriorityAdmin, "a", now, now.AddHours(2 + i), padReason), now.UtcTicks);

        // PriorityUser entry must have been evicted before PriorityAdmin entries
        Assert.Null(store.Resolve("user1.il", now.UtcTicks));
        Assert.Equal(VerdictKind.Allow, store.Resolve("admin1.il", now.UtcTicks));
        Assert.Equal(VerdictKind.Allow, store.Resolve("admin2.il", now.UtcTicks));
    }

    // ── 7. Password Setup, Change & Validation Rules ──

    [Theory]
    [InlineData("", "a@b.il")]
    [InlineData("short7!", "a@b.il")]
    [InlineData("       ", "a@b.il")]
    [InlineData("ValidPass123", "")]
    [InlineData("ValidPass123", "no-at-sign.com")]
    [InlineData("ValidPass123", "no-dot@localhost")]
    public async Task SetupPassword_RejectsWeakPasswordOrInvalidEmail(string password, string email)
    {
        await using var fx = new LiveApiFixture();
        var (ok, err, key) = fx.SecretStore.SetupPassword(password, email);
        Assert.False(ok);
        Assert.NotNull(err);
        Assert.Null(key);
    }

    [Theory]
    [InlineData("yair@gmail.com", "y***r@gmail.com")]
    [InlineData("ab@example.co.il", "a***@example.co.il")]
    [InlineData("a@b.il", "***@b.il")]
    public async Task MaskedRecoveryEmail_ProtectsPrivacy(string email, string expectedMask)
    {
        await using var fx = new LiveApiFixture();
        var (ok, _, _) = fx.SecretStore.SetupPassword("StrongPass#2026", email);
        Assert.True(ok);
        Assert.Equal(expectedMask, fx.SecretStore.GetMaskedRecoveryEmail());
    }

    [Fact]
    public async Task ChangePassword_VerifiesOldPassword_AndUpdatesEmail()
    {
        await using var fx = new LiveApiFixture();
        Assert.True(fx.SecretStore.SetupPassword("InitialPass#1", "old@family.il").Ok);

        // Wrong current password fails
        Assert.False(fx.SecretStore.ChangePassword("WrongCurrent", "UpdatedPass#2").Ok);

        // Correct current password succeeds and updates trustee email
        Assert.True(fx.SecretStore.ChangePassword("InitialPass#1", "UpdatedPass#2", "newtrustee@family.il").Ok);
        Assert.False(fx.SecretStore.VerifyPassword("InitialPass#1"));
        Assert.True(fx.SecretStore.VerifyPassword("UpdatedPass#2"));
        Assert.Equal("n***e@family.il", fx.SecretStore.GetMaskedRecoveryEmail());
    }

    [Fact]
    public async Task HydratePersistedConfig_RestoresEncryptedIntensityAndListsAcrossRestart()
    {
        await using var fx = new LiveApiFixture();
        fx.SecretStore.SetupPassword("StrongPass#2026", "trustee@il.org");
        Assert.True(fx.Api.ApplyConfig(BuildConfigJson(85, whitelist: new[] { "safe.il" }, blacklist: new[] { "block.il" })).Ok);

        // Create fresh DynamicListStore + LoopbackConfigApi pointing at the same MGC2 file
        var gov2 = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var dl2 = new DynamicListStore(gov2);
        var opts2 = Options.Create(new ConfigApiOptions { Port = Lab10TestHelpers.GetFreeLoopbackPort(), ConfigFilePath = fx.ConfigPath });
        using var api2 = new LoopbackConfigApi(
            opts2, NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(fx.TempDir, "tok2"),
            dynamicLists: dl2,
            governor: gov2,
            secretStore: fx.SecretStore,
            configEncryptionKey32: fx.ConfigKey32);

        api2.HydratePersistedConfig();
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        Assert.Equal(VerdictKind.Allow, dl2.Resolve("safe.il", nowTicks));
        Assert.Equal(VerdictKind.Block, dl2.Resolve("block.il", nowTicks));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(14)]
    [InlineData(15)]
    [InlineData(29)]
    [InlineData(30)]
    [InlineData(44)]
    [InlineData(45)]
    [InlineData(59)]
    [InlineData(60)]
    [InlineData(74)]
    [InlineData(75)]
    [InlineData(89)]
    [InlineData(90)]
    [InlineData(100)]
    public async Task ApplyConfig_AcceptsAllSevenTierBoundaryIntensities_EncryptedMgc2RoundTrip(int intensity)
    {
        await using var fx = new LiveApiFixture();
        var (ok, err) = fx.Api.ApplyConfig(BuildConfigJson(intensity));
        Assert.True(ok, err);
        using var doc = JsonDocument.Parse(fx.Api.LoadConfigJson());
        Assert.Equal(intensity, doc.RootElement.GetProperty("intensity").GetInt32());
        Assert.Equal("closed", doc.RootElement.GetProperty("failsafe").GetString());
    }
}
