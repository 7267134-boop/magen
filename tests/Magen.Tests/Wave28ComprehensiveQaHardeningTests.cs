extern alias aiworker;

namespace Magen.Tests;

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CsCheck;
using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using WordPieceTokenizerRef = aiworker::Magen.AI.Worker.WordPieceTokenizer;

/// <summary>
/// Magen 2.6.2 Wave-28 Comprehensive QA Hardening Suite (55+ managed cross-platform tests).
/// Empirically verifies all Stage 2 hardened fixes across Core/Auth/Recovery, FastPath Storage
/// &amp; Encryption, FastPath DNS &amp; Zero-Outbound, Shared Math &amp; Pipeline, MITM &amp; Inspection
/// Engines, AI &amp; Interception, Multi-Threaded Concurrency, and CsCheck Fuzzing.
/// </summary>
public sealed class Wave28ComprehensiveQaHardeningTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave28ComprehensiveQaHardeningTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-w28-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch { /* best-effort cleanup */ }
    }

    private string SubDir(string name)
    {
        var dir = Path.Combine(_tempRoot, $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    // =========================================================================
    // 1. CORE / AUTH / RECOVERY / LOOPBACK CONFIG API
    // =========================================================================

    [Fact]
    public async Task Core01_LiveLoopbackTcp_AuthSetup_ChangePassword_Challenge_AndVerify_EndToEnd()
    {
        var dir = SubDir("core01");
        var port = GetFreeLoopbackPort();
        using var rsa = RSA.Create(2048);
        var secretStore = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        var rsaRecovery = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var updateGate = new RuntimeUpdatePolicyGate();
        var opts = Options.Create(new ConfigApiOptions
        {
            Port = port,
            ConfigFilePath = Path.Combine(dir, "dynamic-filtering.json"),
            MaxBodyBytes = 65536,
        });

        using var api = new LoopbackConfigApi(
            opts,
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "session.token"),
            secretStore: secretStore,
            rsaRecovery: rsaRecovery,
            updateGate: updateGate,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await api.StartAsync(cts.Token);
        try
        {
            await WaitForPortOpenAsync(port, cts.Token);

            // OPTIONS /api/auth/setup must include POST in Access-Control-Allow-Methods
            var preflight = await SendRawHttpAsync(
                port,
                $"OPTIONS /api/auth/setup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 204 No Content", preflight, StringComparison.Ordinal);
            Assert.Contains("POST", preflight, StringComparison.Ordinal);

            // GET /api/auth/status -> hasPassword = false
            var status1 = await SendRawHttpAsync(
                port,
                $"GET /api/auth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {api.SessionToken}\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK", status1, StringComparison.Ordinal);
            using (var sDoc = JsonDocument.Parse(ExtractHttpBody(status1))) Assert.False(sDoc.RootElement.GetProperty("hasPassword").GetBoolean());

            // POST /api/auth/setup -> 200 OK (proves CORE-01 404 bug is fixed!)
            var setupBody = JsonSerializer.Serialize(new { password = "FirstStrong#2026", recoveryEmail = "owner@magen.test" });
            var setupResp = await SendRawHttpAsync(port, BuildPostRequest(port, "/api/auth/setup", api.SessionToken, setupBody));
            Assert.StartsWith("HTTP/1.1 200 OK", setupResp, StringComparison.Ordinal);
            Assert.Contains("offlineRecoveryKey", ExtractHttpBody(setupResp), StringComparison.Ordinal);

            // POST /api/auth/change-password -> 200 OK
            var changeBody = JsonSerializer.Serialize(new { currentPassword = "FirstStrong#2026", newPassword = "SecondStrong#2026" });
            var changeResp = await SendRawHttpAsync(port, BuildPostRequest(port, "/api/auth/change-password", api.SessionToken, changeBody));
            Assert.StartsWith("HTTP/1.1 200 OK", changeResp, StringComparison.Ordinal);
            Assert.True(secretStore.VerifyPassword("SecondStrong#2026"));

            // POST /api/auth/recovery/challenge -> 200 OK with MAGEN-R1 challenge
            var chResp = await SendRawHttpAsync(port, BuildPostRequest(port, "/api/auth/recovery/challenge", api.SessionToken, "{}"));
            Assert.StartsWith("HTTP/1.1 200 OK", chResp, StringComparison.Ordinal);
            using var chDoc = JsonDocument.Parse(ExtractHttpBody(chResp));
            var challenge = chDoc.RootElement.GetProperty("challengeCode").GetString()!;
            Assert.StartsWith("MAGEN-R2.", challenge, StringComparison.Ordinal);

            // POST /api/auth/recovery/verify -> 200 OK and resets password
            var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            var verifyBody = JsonSerializer.Serialize(new { challengeCode = challenge, resetToken = sig, newPassword = "RecoveredStrong#2026" });
            var verifyResp = await SendRawHttpAsync(port, BuildPostRequest(port, "/api/auth/recovery/verify", api.SessionToken, verifyBody));
            Assert.StartsWith("HTTP/1.1 200 OK", verifyResp, StringComparison.Ordinal);
            Assert.True(secretStore.VerifyPassword("RecoveredStrong#2026"));
        }
        finally
        {
            await cts.CancelAsync();
            await api.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void Core02_LoopbackConfigApi_Mgc2AesGcm_RoundTrip_AndTamperRejection()
    {
        var dir = SubDir("core02");
        var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
        var key = RandomNumberGenerator.GetBytes(32);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            configEncryptionKey32: key);

        var payload = """{"intensity":72,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":["secret-bank.co.il"]}""";
        var (ok, err) = api.ApplyConfig(payload);
        Assert.True(ok, err);

        var raw = File.ReadAllBytes(cfgPath);
        Assert.Equal("MGC2", Encoding.ASCII.GetString(raw, 0, 4));
        Assert.DoesNotContain("secret-bank.co.il", Encoding.UTF8.GetString(raw));
        Assert.Contains("secret-bank.co.il", api.LoadConfigJson());

        // Flip 1 byte in ciphertext -> LoadConfigJson must catch CryptographicException and never leak/crash
        raw[^1] ^= 0xFF;
        File.WriteAllBytes(cfgPath, raw);
        var fallbackJson = api.LoadConfigJson();
        Assert.DoesNotContain("secret-bank.co.il", fallbackJson);
    }

    [Fact]
    public void Core11_SecretStore_OfflineRecoveryKey_OneTimeBurn_AndLockoutEnforcement()
    {
        var dir = SubDir("core11");
        var now = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
        var store = new DpapiMachineSecretStore(
            dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            applyAcl: false,
            clock: () => now);

        var (ok, err, offlineKey) = store.SetupPassword("InitPass#2026", "user@example.com");
        Assert.True(ok, err);
        Assert.NotNull(offlineKey);

        // Re-running SetupPassword when already configured must fail closed
        var (reSetupOk, _) = store.SetupPassword("Hijack#2026", "evil@example.com") is var res ? (res.Ok, res.Error) : (false, null);
        Assert.False(reSetupOk);

        // Trigger exponential backoff lockout with 3 wrong ChangePassword attempts
        Assert.False(store.ChangePassword("bad-1", "NewPass#1").Ok);
        Assert.False(store.ChangePassword("bad-2", "NewPass#1").Ok);
        Assert.False(store.ChangePassword("bad-3", "NewPass#1").Ok);
        Assert.True(store.IsLockedOut(out _));
        Assert.False(store.ChangePassword("InitPass#2026", "NewPass#1").Ok);

        // Advance past lockout -> offline recovery key works ONCE, then is permanently burned!
        now = now.AddSeconds(DpapiMachineSecretStore.BaseBackoffSeconds + 2);
        var (reset1, resetErr1) = store.VerifyOfflineRecoveryKeyAndResetPassword(offlineKey!, "ResetPass#2026");
        Assert.True(reset1, resetErr1);
        Assert.True(store.VerifyPassword("ResetPass#2026"));

        // Second use of the exact same offline recovery key MUST be rejected (burned!)
        var (reset2, _) = store.VerifyOfflineRecoveryKeyAndResetPassword(offlineKey!, "ReplayPass#2026");
        Assert.False(reset2);
        Assert.True(store.VerifyPassword("ResetPass#2026"));
    }

    [Fact]
    public void Core08_RsaRecoveryChallengeVerifier_EmailBinding_AndBadSigDoesNotBurnChallenge()
    {
        using var rsa = RSA.Create(2048);
        using var wrongRsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());

        var emailHash = DpapiMachineSecretStore.HashEmailHex("parent@magen.org");
        var otherHash = DpapiMachineSecretStore.HashEmailHex("attacker@evil.org");
        var challenge = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));

        var badSig = Convert.ToBase64String(wrongRsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var goodSig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // 1. Tampered challenge fails WITHOUT burning the valid pending challenge
        Assert.False(verifier.VerifySignedResetToken(challenge + "X", goodSig, expectedEmailHashHex: emailHash));

        // 2. Valid signature + matching email hash succeeds ONCE
        Assert.True(verifier.VerifySignedResetToken(challenge, goodSig, expectedEmailHashHex: emailHash));

        // 3. Replay is blocked
        Assert.False(verifier.VerifySignedResetToken(challenge, goodSig, expectedEmailHashHex: emailHash));

        // 4. Wrong key signature fails on fresh challenge
        var ch2 = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        var badSig2 = Convert.ToBase64String(wrongRsa.SignData(Encoding.UTF8.GetBytes(ch2), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.False(verifier.VerifySignedResetToken(ch2, badSig2, expectedEmailHashHex: emailHash));

        // 5. Mismatched email hash binding fails even with a cryptographically valid RSA signature (CORE-08)
        var ch3 = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        var goodSig3 = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(ch3), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.False(verifier.VerifySignedResetToken(ch3, goodSig3, expectedEmailHashHex: otherHash));
    }

    [Fact]
    public void Core10_WatchdogArbiter_PostCooldown_AllowsStrictlyOneProbeRestart()
    {
        var arbiter = new WatchdogArbiter();
        var t = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

        // Exhaust all 5 restarts within 1-minute budget window
        for (int i = 0; i < WatchdogArbiter.BudgetMaxRestarts; i++)
            Assert.True(arbiter.OnServiceDied(t.AddSeconds(i * 2)));

        // 6th death enters lockdown
        var lockdownStart = t.AddSeconds(20);
        Assert.False(arbiter.OnServiceDied(lockdownStart));
        Assert.True(arbiter.InLockdown);
        Assert.NotNull(arbiter.LockdownUntil);

        // Advance past cooldown -> strictly ONE probe restart allowed, then immediate re-lockdown on 2nd death
        var afterCooldown = arbiter.LockdownUntil!.Value.AddSeconds(1);
        Assert.True(arbiter.OnServiceDied(afterCooldown), "First post-cooldown probe must be admitted.");
        Assert.False(arbiter.OnServiceDied(afterCooldown.AddSeconds(1)), "Second immediate death must re-enter lockdown.");
        Assert.True(arbiter.InLockdown);
    }

    [Fact]
    public void Core06_LoopbackConfigApi_WhitelistBlacklistRemoval_EvictsPriorUiEntries()
    {
        var dir = SubDir("core06");
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        using var lists = new DynamicListStore(gov);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            dynamicLists: lists);

        var cfg1 = """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"whitelist":["keep.org","remove-me.org"],"blacklist":["bad1.test","bad2.test"]}""";
        Assert.True(api.ApplyConfig(cfg1).Ok);
        var nowTicks = DateTimeOffset.UtcNow.UtcTicks;
        Assert.Equal(VerdictKind.Allow, lists.Resolve("remove-me.org", nowTicks));
        Assert.Equal(VerdictKind.Block, lists.Resolve("bad2.test", nowTicks));

        // Update config removing "remove-me.org" and "bad2.test"
        var cfg2 = """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"whitelist":["keep.org"],"blacklist":["bad1.test"]}""";
        Assert.True(api.ApplyConfig(cfg2).Ok);

        Assert.Equal(VerdictKind.Allow, lists.Resolve("keep.org", nowTicks));
        Assert.Null(lists.Resolve("remove-me.org", nowTicks));
        Assert.Equal(VerdictKind.Block, lists.Resolve("bad1.test", nowTicks));
        Assert.Null(lists.Resolve("bad2.test", nowTicks));
    }

    [Theory]
    [InlineData("http://insecure.example/recover", false, null)]
    [InlineData("javascript:alert(1)", false, null)]
    [InlineData("ftp://files.example/recover", false, null)]
    [InlineData("not-a-url", false, null)]
    [InlineData("https://magen-recovery.pages.dev", true, "https://magen-recovery.pages.dev")]
    public void Core13_LoopbackConfigApi_RecoveryPortalUrl_EnforcesHttpsOnly(string candidateUrl, bool expectedOk, string? expectedUrl)
    {
        var dir = SubDir("core13");
        var gate = new RuntimeUpdatePolicyGate();
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            updateGate: gate);

        var payload = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
            updates = new
            {
                strictZeroOutboundMode = false,
                autoCheckVersionUpdates = false,
                autoUpdateDnsDatabases = false,
                dnsRefreshIntervalHours = 24,
                autoUpdateDictionariesAndModels = false,
                recoveryPortalUrl = candidateUrl,
            },
        });

        var (ok, err) = api.ApplyConfig(payload);
        Assert.Equal(expectedOk, ok);
        if (expectedOk) Assert.Equal(expectedUrl, gate.RecoveryPortalUrl);
        else Assert.Contains("https://", err ?? "", StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // 2. FASTPATH STORAGE & ENCRYPTION
    // =========================================================================

    [Fact]
    public void Stor01_ShardedDiskVerdictStore_AesGcmNonces_AreUniqueAcrossResizeAndShrink()
    {
        var dir = SubDir("stor01");
        uint now = 1_800_000_000u;
        var seenNonces = new HashSet<string>(StringComparer.Ordinal);

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            for (ulong k = 1; k <= 30; k++)
                store.PutCostAware(VerdictNamespace.AssetHash, k, ActionDirective.BlockConnection, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable);
            store.Flush();

            CollectPageNonces(dir, seenNonces);
            int beforeCount = seenNonces.Count;
            Assert.True(beforeCount >= 2);

            // Resize down to 0 and back up -> fresh CSPRNG nonce prefixes MUST never collide with previous nonces!
            store.ResizeQuotaBytes(0);
            store.ResizeQuotaBytes(256 * 1024);
            for (ulong k = 100; k <= 130; k++)
                store.PutCostAware(VerdictNamespace.AssetHash, k, ActionDirective.BlockConnection, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable);
            store.Flush();

            int newPages = 0;
            foreach (var file in Directory.GetFiles(dir, "verdict_shard_*.mgdb"))
            {
                var raw = ReadAllBytesShared(file);
                for (int off = 0; off + Constants.VerdictPageSizeBytes <= raw.Length; off += Constants.VerdictPageSizeBytes)
                {
                    if (raw[off] == (byte)'M' && raw[off + 1] == (byte)'G')
                    {
                        var nonceHex = Convert.ToHexString(raw.AsSpan(off + 4, 12));
                        Assert.True(seenNonces.Add(nonceHex), $"AES-256-GCM nonce reuse detected: {nonceHex}");
                        newPages++;
                    }
                }
            }
            Assert.True(newPages >= 1);
        }
    }

    [Fact]
    public void Stor03_ShardedDiskVerdictStore_LiveShrink_DeletesOrphanShardFiles()
    {
        var dir = SubDir("stor03");
        uint now = 1_800_000_000u;
        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512L * 1024, shardCount: 4, nowUnixSeconds: () => now, enableEncryption: true);
        ulong aiKey = 0x55AA55AA11223344UL;
        store.PutCostAware(VerdictNamespace.AssetHash, aiKey, ActionDirective.BlockConnection, 50, ComputeCostTier.L4OnnxVision, ContentVolatility.Immutable);
        for (ulong k = 1; k <= 32; k++)
            store.PutCostAware(VerdictNamespace.DomBlock, k, ActionDirective.Allow, 50, ComputeCostTier.L2DomText, ContentVolatility.Volatile);
        store.Flush();

        Assert.Equal(4, Directory.GetFiles(dir, "verdict_shard_*.mgdb").Length);

        // Shrink to 256 KB -> retired shard files are deleted & recreated cleanly (stale L2 pages wiped, L4 AI verdict preserved!)
        store.ResizeQuotaBytes(256L * 1024);
        Assert.Equal(256L * 1024, store.ActiveQuotaBytes);
        Assert.True(store.TryGet(VerdictNamespace.AssetHash, aiKey, 50, out var survived));
        Assert.Equal(ActionDirective.BlockConnection, survived.Directive);

        // Shrink to 0 -> ALL shard files on disk are deleted cleanly!
        store.ResizeQuotaBytes(0);
        Assert.Empty(Directory.GetFiles(dir, "verdict_shard_*.mgdb"));
    }

    [Fact]
    public void Stor05_ShardedDiskVerdictStore_PutCostAware_DiskMode_ImmediateLookupHit()
    {
        var dir = SubDir("stor05");
        uint now = 1_800_000_000u;
        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);
        Assert.True(store.IsDiskEnabled);

        const ulong probationKey = 0x123456789ABCDEF0UL;
        // Single cheap L2 Allow hits W-TinyLFU probation -> must still be immediately visible via shard hot tier!
        store.PutCostAware(VerdictNamespace.DomBlock, probationKey, ActionDirective.Allow, 50, ComputeCostTier.L2DomText, ContentVolatility.Volatile);

        Assert.True(store.TryGet(VerdictNamespace.DomBlock, probationKey, 50, out var hit));
        Assert.Equal(ActionDirective.Allow, hit.Directive);
    }

    [Fact]
    public void Stor06_PerShardCuckooFilter_CollisionAndDelete_ZeroFalseNegatives()
    {
        var filter = new PerShardCuckooFilter(4096);
        var keys = new List<ulong>(1000);
        for (ulong i = 1; i <= 1000; i++)
        {
            ulong k = i * 0x9E3779B97F4A7C15UL;
            if (filter.Add(k))
                keys.Add(k);
        }

        // Delete first half, verify every single remaining key has 0 false negatives
        int half = keys.Count / 2;
        for (int i = 0; i < half; i++)
            Assert.True(filter.Delete(keys[i]));

        for (int i = half; i < keys.Count; i++)
            Assert.True(filter.MayContain(keys[i]), $"False negative on surviving key index {i}");
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(64, true)]
    [InlineData(1024, true)]
    [InlineData(4096, true)]
    [InlineData(4097, false)]
    public void StorCap_LoopbackConfigApi_DiskCacheMb_ExactBoundaries_0To4096Mb(int diskCacheMb, bool expectedOk)
    {
        var dir = SubDir("storcap");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"));

        var json = JsonSerializer.Serialize(new { intensity = 50, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb } });
        var (ok, _) = api.ApplyConfig(json);
        Assert.Equal(expectedOk, ok);
    }

    [Fact]
    public void Stor11_12_DynamicStatePersistence_EncryptedByDefault_AndRejectsPlaintextDowngrade()
    {
        var dir = SubDir("stor11");
        var path = Path.Combine(dir, "dynamic-state.bin");
        var now = DateTimeOffset.UtcNow;

        // Default constructor enables encryption by default (useMachineSealedKey = true)
        var defaultPersist = new DynamicStatePersistence(path, () => now.UtcTicks);
        Assert.True(defaultPersist.IsEncryptionEnabled);

        // With explicit 32B key, plaintext JSON downgrade on disk MUST be rejected
        var key = RandomNumberGenerator.GetBytes(32);
        var encPersist = new DynamicStatePersistence(path, () => now.UtcTicks, encryptionKey32: key);
        File.WriteAllText(path, """{"SchemaVersion":2,"Entries":[{"Domain":"sneaky.example","IsBlock":false,"Priority":0,"Source":"user","AddedUtcTicks":639000000000000000,"ExpiresUtcTicks":640000000000000000,"Reason":"downgrade"}]}""");

        using var store = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
        Assert.Equal(0, encPersist.Load(store));
        Assert.True(encPersist.LastLoadFaults > 0);
    }

    [Fact]
    public void Stor17_DynamicListStore_OversizedUpdate_DoesNotWipeExistingEntries()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        gov.UpdateBudgets(historyBytes: 4096, scoreCacheBytes: 4096, whitelistBytes: 1024, blacklistBytes: 1024);
        using var store = new DynamicListStore(gov);
        var now = DateTimeOffset.UtcNow;

        Assert.True(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("keep-safe.org", false, 0, "user", now, now.AddDays(1), "ok"), now.UtcTicks));

        // Oversized entry exceeding entire 1024B whitelist budget must fail WITHOUT wiping "keep-safe.org"!
        var hugeReason = new string('X', 2000);
        Assert.False(store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("oversized.org", false, 0, "user", now, now.AddDays(1), hugeReason), now.UtcTicks));
        Assert.Equal(VerdictKind.Allow, store.Resolve("keep-safe.org", now.UtcTicks));
    }

    [Fact]
    public void Stor21_PerceptualHashIndex_IntOverflowDimensions_FailSafeWithoutThrowing()
    {
        using var idx = new PerceptualHashIndex();
        var smallBuf = new byte[64];

        // 65536 * 65536 * 4 overflows 32-bit int to 0! Must fail safe (return 0) without throwing.
        Assert.Equal(0UL, idx.ComputeDHash64FromRgba(smallBuf, 65536, 65536));
        Assert.Equal(0UL, idx.ComputeDHash64FromGrayscale(smallBuf, 65536, 65536));
        Assert.Equal(0, idx.ComputeQualityScoreFromRgba(smallBuf, 65536, 65536));
    }

    [Fact]
    public void Stor26_ResourceGovernor_LargePayloadOverflow_RejectedCleanly()
    {
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(50));
        gov.UpdateBudgets(historyBytes: 4096, scoreCacheBytes: 4096, whitelistBytes: 4096, blacklistBytes: 4096);

        Assert.True(gov.TryReserveAndCommit(CacheNamespace.DynamicWhitelist, 100));
        long usedBefore = gov.Used(CacheNamespace.DynamicWhitelist);

        // int.MaxValue + EntryOverheadBytes would overflow signed int32 to negative!
        Assert.False(gov.TryReserveAndCommit(CacheNamespace.DynamicWhitelist, int.MaxValue));
        Assert.Equal(usedBefore, gov.Used(CacheNamespace.DynamicWhitelist));
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(0.0)]
    [InlineData(1.0)]
    [InlineData(-0.1)]
    public void Stor24_BloomFilter_NaN_AndInvalidFalsePositiveRate_ThrowsArgumentOutOfRange(double badFpr)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(1000, badFpr));
    }

    // =========================================================================
    // 3. FASTPATH DNS & ZERO-OUTBOUND
    // =========================================================================

    [Fact]
    public void Dns01_Shrd03_RuntimeUpdatePolicyGate_AtomicSnapshot_AndStrictZeroOutbound()
    {
        var gate = new RuntimeUpdatePolicyGate();
        gate.Apply(
            strictZeroOutboundMode: true,
            autoCheckVersionUpdates: true,
            autoUpdateDnsDatabases: true,
            dnsRefreshIntervalHours: 12,
            autoUpdateDictionariesAndModels: true,
            recoveryPortalUrl: "https://magen-recovery.pages.dev");

        Assert.True(gate.StrictZeroOutboundMode);
        Assert.False(gate.IsDnsAutoUpdateAllowed);
        Assert.False(gate.AutoCheckVersionUpdates);
        Assert.False(gate.AutoUpdateDictionariesAndModels);
        Assert.Equal(12, gate.DnsRefreshIntervalHours);

        gate.Apply(
            strictZeroOutboundMode: false,
            autoCheckVersionUpdates: true,
            autoUpdateDnsDatabases: true,
            dnsRefreshIntervalHours: 24,
            autoUpdateDictionariesAndModels: false,
            recoveryPortalUrl: "https://magen-recovery.pages.dev");

        Assert.False(gate.StrictZeroOutboundMode);
        Assert.True(gate.IsDnsAutoUpdateAllowed);
        Assert.True(gate.AutoCheckVersionUpdates);
        Assert.False(gate.AutoUpdateDictionariesAndModels);
    }

    [Fact]
    public void Dns04_DomainVerdictEngine_ParentSuffixSubdomainWalk_BlocksSubdomains_StopsBeforeTld()
    {
        var blocked = BinaryFuseFilter.Create(["bad-parent.example"]);
        using var engine = new DomainVerdictEngine(blocked, new RadixRuleSet());

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("bad-parent.example"));
        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("sub.bad-parent.example"));
        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("a.b.c.bad-parent.example"));
        Assert.Equal(VerdictKind.Unclear, engine.EvaluateDomain("good-sibling.example"));
    }

    [Fact]
    public void Dns06_UnifiedFastAccessGate_L1DnsBlock_AlwaysBeats_UrlPrefixAllow()
    {
        var dir = SubDir("dns06");
        uint now = 1_800_000_000u;
        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now);
        var rep = new SiteReputationStore(() => now);
        using var urlRules = new UrlPrefixRuleStore(store);
        urlRules.AddRule("evil-blocked.example/", ActionDirective.Allow, intensityBucket: 100);

        using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create(["evil-blocked.example"]), new RadixRuleSet(), diskVerdictStore: store);
        var gate = new UnifiedFastAccessGate(dns, store, rep, urlRules);

        var res = gate.EvaluateUrlFast("evil-blocked.example", "/innocent-page", activeIntensity: 50);
        Assert.True(res.IsResolved);
        Assert.Equal(ActionDirective.BlockConnection, res.Directive);
        Assert.Equal("L1_DnsBlock", res.SourceStage);
    }

    [Fact]
    public void Dns13_StaticListLoader_DirectoryNamedWhite_DoesNotInvertBlacklist()
    {
        var whiteDir = Path.Combine(_tempRoot, $"white_dir_{Guid.NewGuid():N}");
        Directory.CreateDirectory(whiteDir);
        var blPath = Path.Combine(whiteDir, "blacklist.txt");
        File.WriteAllText(blPath, "0.0.0.0 evil-one.example evil-two.example\n");

        var result = StaticListLoader.Load([blPath]);
        Assert.Contains("evil-one.example", result.BlockedDomains);
        Assert.Contains("evil-two.example", result.BlockedDomains);
        Assert.DoesNotContain("evil-one.example", result.AllowedDomains);
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void Dns10_DomainVerdictEngine_RemoveNodeAndBlurNode_MapToBlock(ActionDirective directive)
    {
        var dir = SubDir("dns10");
        uint now = 1_800_000_000u;
        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now);
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(null), new RadixRuleSet(), diskVerdictStore: store);

        engine.RecordLearnedVerdict("surgical-blocked.example", directive, intensityBucket: 50);
        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("surgical-blocked.example"));
    }

    // =========================================================================
    // 4. SHARED MATH & PIPELINE
    // =========================================================================

    [Fact]
    public void Shrd01_PipelinePriorFusion_LogitAndSigmoid_HandleNaNAndInfinities_FailSafe()
    {
        Assert.Equal(0.0, PipelinePriorFusion.Logit(double.NaN));
        Assert.Equal(0.5, PipelinePriorFusion.Sigmoid(double.NaN));
        Assert.True(double.IsFinite(PipelinePriorFusion.Sigmoid(double.PositiveInfinity)));
        Assert.True(double.IsFinite(PipelinePriorFusion.Sigmoid(double.NegativeInfinity)));
        Assert.True(PipelinePriorFusion.Sigmoid(double.PositiveInfinity) > 0.9999);
        Assert.True(PipelinePriorFusion.Sigmoid(double.NegativeInfinity) < 0.0001);

        // Strict monotonicity across [-25, 25]
        double prev = PipelinePriorFusion.Sigmoid(-25.0);
        for (double x = -24.0; x <= 25.0; x += 1.0)
        {
            double curr = PipelinePriorFusion.Sigmoid(x);
            Assert.True(curr >= prev, $"Sigmoid regressed at x={x}: {curr} < {prev}");
            prev = curr;
        }

        // Non-finite probability in ClassifySpectrumBand fails safe to OrangeHighSuspicion
        var nanFusion = new PriorFusionResult(
            Decision: PriorFusionDecision.EscalateGrayBand,
            FusedProbability: double.NaN,
            FusedLogOdds: double.NaN,
            EffectiveThreshold: 0.5,
            EffectiveAllowThreshold: 0.15,
            BaseThreshold: 0.5);
        Assert.Equal(RiskSpectrumBand.OrangeHighSuspicion, PipelinePriorFusion.ClassifySpectrumBand(in nanFusion));
    }

    [Fact]
    public void Shrd06_IntensityProfile_And_HalachicModestyProfile_NaN_FailSafeToNeutral50()
    {
        var profile = IntensityProfile.FromIntensity(double.NaN);
        Assert.Equal(50.0, profile.Intensity);

        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        var halachic = binder.Resolve(double.NaN);
        Assert.Equal(50.0, halachic.Intensity);
    }

    [Fact]
    public void Shrd04_PipelineRunner_NullStageOutcome_AndInternalTimeout_FailClosed()
    {
        var fco = FilteringContextObject.Create(1, "https://example.org", isHeadless: false);

        // Stage returning null! must fail closed
        var runnerNull = new PipelineRunner([new NullReturningStage()]);
        var outNull = runnerNull.Run(new PipelineContext(fco), CancellationToken.None);
        Assert.Equal(StageOutcomeKind.FailClosed, outNull.Kind);

        // Stage throwing OperationCanceledException while external CT is NOT canceled must fail closed
        var runnerTimeout = new PipelineRunner([new InternalTimeoutStage()]);
        var outTimeout = runnerTimeout.Run(new PipelineContext(fco), CancellationToken.None);
        Assert.Equal(StageOutcomeKind.FailClosed, outTimeout.Kind);
    }

    [Fact]
    public void Shrd12_TrustPolicyLoader_RejectsEmptyPattern_AndUnknownMatchType()
    {
        var dir = SubDir("shrd12");
        var path = Path.Combine(dir, "trust.json");
        File.WriteAllText(path, """
            {
              "trustEnabled": true,
              "rules": [
                { "id": "empty-pat", "matchType": "fileNameExact", "pattern": "   ", "grantedTrust": "TrustedSystem", "requireSignature": false },
                { "id": "bad-match", "matchType": "unknownWildcard", "pattern": "app.exe", "grantedTrust": "TrustedSystem", "requireSignature": false }
              ]
            }
            """);

        var doc = TrustPolicyLoader.Load(path);
        Assert.Empty(doc.Rules);
    }

    // =========================================================================
    // 5. MITM & INSPECTION ENGINES
    // =========================================================================

    [Fact]
    public void Mitm07_SniExtractor_DeeplyFragmentedAndMalformedClientHello_NoStackOverflow()
    {
        // Craft multi-record TLS Handshake where inner payload contains another TLS record header (would recurse infinitely before MITM-07!)
        var payload = new byte[128];
        // Outer TLS Record 1: Handshake (0x16), TLS 1.2 (0x03 0x03), len = 20
        payload[0] = 0x16; payload[1] = 0x03; payload[2] = 0x03; payload[3] = 0x00; payload[4] = 20;
        // Handshake header: ClientHello (0x01), total handshake len = 50 (> 20 -> triggers reassembly!)
        payload[5] = 0x01; payload[6] = 0x00; payload[7] = 0x00; payload[8] = 50;
        // Outer TLS Record 2 at offset 25: Handshake (0x16), TLS 1.2, len = 40
        payload[25] = 0x16; payload[26] = 0x03; payload[27] = 0x03; payload[28] = 0x00; payload[29] = 40;

        var ok = SniExtractor.TryExtractSniStrict(payload, out var sni, out _);
        Assert.False(ok);
        Assert.Null(sni);
    }

    [Fact]
    public void Mitm01_Http11Filter_Smuggling_ClPlusTe_AndDuplicateCl_Rejected()
    {
        var clTeReq = "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n"u8;
        var res1 = Http11.ValidateRequestFraming(clTeReq);
        Assert.Equal(HttpFramingKind.Invalid, res1.Kind);

        var dupClReq = "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 12\r\n\r\n"u8;
        var res2 = Http11.ValidateRequestFraming(dupClReq);
        Assert.Equal(HttpFramingKind.Invalid, res2.Kind);

        var exoticTeResp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"u8;
        var res3 = Http11.ValidateResponseFraming(exoticTeResp);
        Assert.Equal(HttpFramingKind.Invalid, res3.Kind);
    }

    [Fact]
    public void Mitm03_Http11Filter_ContentType_ExactSseAndVideoMediaTypes()
    {
        Assert.True(Http11.IsSseResponse("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n"u8));
        Assert.False(Http11.IsSseResponse("HTTP/1.1 200 OK\r\nX-Fake: text/event-stream\r\nContent-Type: text/html\r\n\r\n"u8));
        Assert.False(Http11.IsSseResponse("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream-evil\r\n\r\n"u8));

        Assert.True(Http11.IsVideoResponse("HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n"u8));
        Assert.False(Http11.IsVideoResponse("HTTP/1.1 200 OK\r\nX-Note: video/mp4\r\nContent-Type: text/html\r\n\r\n"u8));
    }

    [Fact]
    public void Insp07_DomTreeSurgicalFilter_RepeatedUnclosedTags_FinishesUnder200ms()
    {
        var sb = new StringBuilder(3000 * 50);
        for (int i = 0; i < 3000; i++)
            sb.Append("<video src=\"x.mp4\"><svg><iframe src=\"https://youtube.com/embed/a\">");
        var adversarialHtml = sb.ToString();

        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(85.0);

        var sw = Stopwatch.StartNew();
        var result = filter.FilterHtml(adversarialHtml, snap);
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 200, $"Expected <200ms (O(n) scan), took {sw.ElapsedMilliseconds}ms");
        Assert.True(result.ElementsInspected >= 3000);
    }

    [Fact]
    public void Insp01_DomTreeSurgicalFilter_CssMultiUrl_AndDataUriSemicolonBypass_Sanitized()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(85.0); // HarediMehadrin -> PlaceholderReplace on CSS bg

        const string html = "<div style=\"background-image: url('data:image/png;base64,iVBORw0KGgo='), url('https://evil.example/hidden.jpg'); color: red\">Hi</div>";
        var res = filter.FilterHtml(html, snap);

        Assert.DoesNotContain("data:image/png", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("evil.example/hidden.jpg", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("color: red", res.Html, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, res.CssBackgroundsFiltered);
    }

    [Fact]
    public void Insp03_VideoStreamExtractor_Mp4Int64BoxSizeOverflow_FailsSafe()
    {
        // Build MP4: valid 16-byte ftyp box + extended-size (size=1) box with largesize = long.MaxValue
        var mp4 = new byte[32];
        BinaryPrimitives.WriteUInt32BigEndian(mp4.AsSpan(0, 4), 16u);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(mp4, 4);
        Encoding.ASCII.GetBytes("isom").CopyTo(mp4, 8);
        BinaryPrimitives.WriteUInt32BigEndian(mp4.AsSpan(16, 4), 1u); // extended 64-bit size
        Encoding.ASCII.GetBytes("moov").CopyTo(mp4, 20);
        BinaryPrimitives.WriteUInt64BigEndian(mp4.AsSpan(24, 8), (ulong)long.MaxValue);

        var extractor = new VideoStreamExtractor();
        using var resMoov = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);
        Assert.Equal(VideoExtractionStatus.DoSMaxBoxSizeExceeded, resMoov.Status);

        // Also verify top-level 'mdat' with largesize = long.MaxValue does not signed-overflow or hang!
        Encoding.ASCII.GetBytes("mdat").CopyTo(mp4, 20);
        using var resMdat = extractor.ExtractFromSpan(mp4, TestContext.Current.CancellationToken);
        Assert.NotEqual(VideoExtractionStatus.MalformedHeader, resMdat.Status);
    }

    // =========================================================================
    // 6. AI & INTERCEPTION
    // =========================================================================

    [Fact]
    public void Int01_WfpNative_FwpByteBlobType_IsExact12()
    {
        Assert.Equal(12, WfpNative.FWP_BYTE_BLOB_TYPE);
    }

    [Fact]
    public void Int09_PacketOps_Ipv6FragmentOffset_AndExtHeaderCap_Enforced()
    {
        // 1. Valid IPv6 + TCP packet (40B IPv6 + 20B TCP)
        var validV6 = new byte[60];
        validV6[0] = 0x60; // IPv6
        BinaryPrimitives.WriteUInt16BigEndian(validV6.AsSpan(4, 2), 20);
        validV6[6] = 6; // NextHeader = TCP
        Assert.True(PacketOps.TryGetIpv6Transport(validV6, out var proto, out var offset));
        Assert.Equal((byte)6, proto);
        Assert.Equal(40, offset);

        // 2. IPv6 with non-first Fragment header (NextHeader=44, fragOffset != 0) -> MUST reject
        var fragV6 = new byte[68];
        fragV6[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(fragV6.AsSpan(4, 2), 28);
        fragV6[6] = 44; // Fragment header
        fragV6[40] = 6; // NextHeader = TCP
        BinaryPrimitives.WriteUInt16BigEndian(fragV6.AsSpan(42, 2), 0x0008); // Fragment offset = 1 (non-first!)
        Assert.False(PacketOps.TryGetIpv6Transport(fragV6, out _, out _));

        // 3. IPv6 with >16 Hop-by-Hop / Routing extension headers -> MUST reject (cap = 16)
        var deepV6 = new byte[40 + 18 * 8 + 20];
        deepV6[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(deepV6.AsSpan(4, 2), (ushort)(18 * 8 + 20));
        deepV6[6] = 0; // Hop-by-Hop
        for (int i = 0; i < 18; i++)
        {
            int pos = 40 + i * 8;
            deepV6[pos] = (i == 17) ? (byte)6 : (byte)43; // Routing header chain -> TCP at end
            deepV6[pos + 1] = 0; // 8 bytes
        }
        Assert.False(PacketOps.TryGetIpv6Transport(deepV6, out _, out _));
    }

    [Fact]
    public void Int10_Int17_PacketOps_Ipv4MoreFragments_AndInvalidTcpUdpLengths_Rejected()
    {
        // Minimal 40-byte IPv4+TCP packet
        var pkt = new byte[40];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 40);
        pkt[9] = 6; // TCP
        pkt[32] = 0x50; // DataOffset = 5 (20B)

        // MF=1 (More Fragments) flag set on first fragment -> MUST be rejected by ApplyOutboundNat
        var mfPkt = (byte[])pkt.Clone();
        mfPkt[6] = 0x20; // MF bit
        Assert.False(PacketOps.ApplyOutboundNat(mfPkt, Constants.MitmProxyPort));

        // Invalid TCP DataOffset = 3 (12 bytes < 20) -> rejected
        var badTcp = (byte[])pkt.Clone();
        badTcp[32] = 0x30;
        Assert.False(PacketOps.IsIpv4WithTransport(badTcp));

        // Invalid UDP Length = 4 (< 8) -> rejected
        var badUdp = new byte[28];
        badUdp[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(badUdp.AsSpan(2, 2), 28);
        badUdp[9] = 17; // UDP
        BinaryPrimitives.WriteUInt16BigEndian(badUdp.AsSpan(24, 2), 4); // invalid < 8
        Assert.False(PacketOps.IsIpv4WithTransport(badUdp));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe", @"C:\Windows\System32", true)]
    [InlineData(@"C:\Windows\System32\drivers\etc", @"C:\Windows\System32\", true)]
    [InlineData(@"C:\Windows\System32_evil\svchost.exe", @"C:\Windows\System32", false)]
    [InlineData(@"C:\Windows\System32evil.exe", @"C:\Windows\System32", false)]
    public void Int08_ProcessAuthenticator_IsPathUnderPrefix_EnforcesTrailingSeparatorBoundary(string path, string prefix, bool expected)
    {
        Assert.Equal(expected, ProcessAuthenticator.IsPathUnderPrefix(path, prefix));
    }

    [Fact]
    public void Int04_TrustClassifier_PolicyBlocked_OverridesPersistentSignedProcessTrustLedger()
    {
        var dir = SubDir("int04");
        var fakeExe = Path.Combine(dir, "BlockedAgent.exe");
        File.WriteAllBytes(fakeExe, Encoding.UTF8.GetBytes("MZ-SIGNED-AGENT-BINARY"));
        var ledgerPath = Path.Combine(dir, "ledger.mgdb");

        var rep = new StubReputationProvider(fakeExe, "Contoso Corp", validSig: true);
        using var ledger = new PersistentSignedProcessTrustLedger(ledgerPath);

        // Step 1: Initially TrustedSystem -> gets cached in PersistentSignedProcessTrustLedger
        var allowPolicy = new TrustPolicyDocument(
        [
            new TrustRule("allow-agent", TrustRuleMatchType.FileNameExact, "BlockedAgent.exe", TrafficTrust.TrustedSystem, RequireSignature: true),
        ], TrustEnabled: true);
        var classifier1 = new TrustClassifier(rep, allowPolicy, _ => null, ledger);
        Assert.Equal(TrafficTrust.TrustedSystem, classifier1.Classify(101, DateTime.UtcNow.Ticks).Trust);

        // Step 2: Policy updated to PolicyBlocked -> MUST override the cached ledger entry!
        var blockPolicy = new TrustPolicyDocument(
        [
            new TrustRule("block-agent", TrustRuleMatchType.FileNameExact, "BlockedAgent.exe", TrafficTrust.PolicyBlocked, RequireSignature: false),
        ], TrustEnabled: true);
        var classifier2 = new TrustClassifier(rep, blockPolicy, _ => null, ledger);
        var decision = classifier2.Classify(102, DateTime.UtcNow.Ticks);
        Assert.Equal(TrafficTrust.PolicyBlocked, decision.Trust);
        Assert.Equal(TrustAction.Block, decision.Action);
    }

    [Fact]
    public void Ai11_WordPieceTokenizer_SurrogatePairs_LoneSurrogates_AndNiqqudFlag_Safe()
    {
        var vocab = string.Join("\n", ["[UNK]", "[CLS]", "[SEP]", "[PAD]", "[MASK]", "שלום", "שָׁלוֹם", "hello"]);

        // 1. stripHebrewNiqqud: true -> strips Niqqud
        var strippedTok = WordPieceTokenizerRef.FromVocabBytes(Encoding.UTF8.GetBytes(vocab), stripHebrewNiqqud: true);
        var t1 = strippedTok.Tokenize("שָׁלוֹם 😀 hello \uD800");
        Assert.Contains("שלום", t1);
        Assert.Contains("hello", t1);

        // 2. stripHebrewNiqqud: false -> preserves Niqqud!
        var preservedTok = WordPieceTokenizerRef.FromVocabBytes(Encoding.UTF8.GetBytes(vocab), stripHebrewNiqqud: false);
        var t2 = preservedTok.Tokenize("שָׁלוֹם");
        Assert.Equal(["שָׁלוֹם"], t2);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void Ai14_AdmissionControl_NonFiniteProbability_FailsClosed(double badProb)
    {
        var ac = new AdmissionControl(maxInFlight: 4);
        var d = ac.Decide(badProb, "img", headless: false);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, d.Kind);
        Assert.Equal(ReasonCode.FailClosedError, d.SafeDefaultVerdict?.Reason);
    }

    [Theory]
    [InlineData("IMG")]
    [InlineData("Video")]
    [InlineData("IFRAME")]
    [InlineData("Object")]
    public void Ai14_AdmissionControl_ElementType_IsCaseInsensitive(string elementType)
    {
        var ac = new AdmissionControl(maxInFlight: 4);
        var d = ac.Decide(0.50, elementType, headless: false);
        Assert.Equal(AdmissionKind.Escalate, d.Kind);
        ac.Release();
    }

    // =========================================================================
    // 7. CONCURRENCY & CSCHECK FUZZING
    // =========================================================================

    [Fact]
    public async Task Conc01_RsaRecoveryChallengeVerifier_16ThreadsConcurrentReplay_ExactlyOneWinner()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        var emailHash = DpapiMachineSecretStore.HashEmailHex("race@magen.org");
        var challenge = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        using var startGate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
        {
            startGate.Wait();
            return verifier.VerifySignedResetToken(challenge, sig, emailHash);
        })).ToArray();

        startGate.Set();
        var results = await Task.WhenAll(tasks);
        Assert.Equal(1, results.Count(static r => r));
    }

    [Fact]
    public async Task Conc02_ProcessCorrelationTable_ConcurrentOnConnectUpdateEvict_ThreadSafe()
    {
        using var table = new ProcessCorrelationTable(ttl: TimeSpan.FromSeconds(5), capacity: 512);
        long baseTicks = DateTimeOffset.UtcNow.UtcTicks;

        var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
        {
            for (int i = 0; i < 200; i++)
            {
                uint pid = (uint)(1000 + tid);
                ushort port = (ushort)(20000 + tid * 250 + i);
                long now = baseTicks + i * TimeSpan.TicksPerMillisecond;
                table.OnConnect(pid, 0xC0A80101u, port, FlowInfo.ProtoTcp, now);
                table.UpdateDecision(0xC0A80101u, port, FlowInfo.ProtoTcp, pid, TrustDecision.FailSafeInspect("conc"));
                _ = table.TryGetWithDecision(0xC0A80101u, port, FlowInfo.ProtoTcp, now, out _, out _, out _, out _);
                if (i % 50 == 0)
                    _ = table.EvictExpired(now + TimeSpan.FromSeconds(10).Ticks);
            }
        })).ToArray();

        await Task.WhenAll(tasks);
        // What/How/Why (SCR-20261226-20, MED-134): Assert real bounded post-eviction count instead of trivial >= 0.
        Assert.InRange(table.Count, 1, 8 * 200);
    }

    [Fact]
    public async Task Conc03_SiteReputationStore_ConcurrentObservationsAndReads_BoundedAndThreadSafe()
    {
        uint now = 1_800_000_000u;
        var store = new SiteReputationStore(() => Volatile.Read(ref now));

        var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
        {
            for (int i = 0; i < 150; i++)
            {
                bool safe = ((tid + i) & 1) == 0;
                var snap = store.RecordObservation($"site-{i % 10}.example", "/feed", safe, ComputeCostTier.L2DomText, safe ? 0.05 : 0.90);
                Assert.True(double.IsFinite(snap.ExpectedSafety) && snap.ExpectedSafety is >= 0.0 and <= 1.0);
                var read = store.GetReputation($"site-{i % 10}.example", "/feed");
                Assert.True(double.IsFinite(read.LowerBound95));
            }
        })).ToArray();

        await Task.WhenAll(tasks);
    }

    [Fact]
    public async Task Conc04_RuntimeUpdatePolicyGate_ConcurrentTogglesAndReads_AtomicInvariant()
    {
        var gate = new RuntimeUpdatePolicyGate();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));

        var ct = TestContext.Current.CancellationToken;
        bool finalStrict = false;
        var writer = Task.Run(() =>
        {
            bool toggle = false;
            while (!cts.IsCancellationRequested)
            {
                toggle = !toggle;
                gate.Apply(
                    strictZeroOutboundMode: toggle,
                    autoCheckVersionUpdates: true,
                    autoUpdateDnsDatabases: true,
                    dnsRefreshIntervalHours: toggle ? 12 : 48,
                    autoUpdateDictionariesAndModels: true,
                    recoveryPortalUrl: "https://magen-recovery.pages.dev");
                Volatile.Write(ref finalStrict, toggle);
            }
        }, ct);

        int sawDnsTrue = 0, sawDnsFalse = 0;
        var readers = Enumerable.Range(0, 4).Select(idx => Task.Run(() =>
        {
            _ = idx;
            while (!cts.IsCancellationRequested)
            {
                // Verify no exceptions and atomic valid interval values
                int hours = gate.DnsRefreshIntervalHours;
                Assert.True(hours is 12 or 24 or 48);
                if (gate.IsDnsAutoUpdateAllowed) Interlocked.Increment(ref sawDnsTrue);
                else Interlocked.Increment(ref sawDnsFalse);
            }
        }, ct)).ToArray();

        await Task.WhenAll(readers.Append(writer));
        // What/How/Why (SCR-20261226-20, MED-134): Replace x || !x tautology with real post-writer invariant checks.
        bool expectStrict = Volatile.Read(ref finalStrict);
        Assert.True(sawDnsTrue > 0 && sawDnsFalse > 0, "Expected concurrent reader to observe both enabled and strict-disabled states.");
        Assert.Equal(!expectStrict, gate.IsDnsAutoUpdateAllowed);
        Assert.Equal(!expectStrict, gate.AutoCheckVersionUpdates);
        Assert.Equal(expectStrict ? 12 : 48, gate.DnsRefreshIntervalHours);
    }

    [Fact]
    public void Fuzz01_CsCheck_PacketOps_ArbitraryBytes_NeverThrows()
    {
        Gen.Byte.Array[0, 128].Sample(raw =>
        {
            _ = PacketOps.IsIpv4WithTransport(raw);
            _ = PacketOps.IsIpv4NonFirstFragment(raw);
            _ = PacketOps.IsIpv6WithTransport(raw);
            _ = PacketOps.TryGetIpv6Transport(raw, out _, out _);
            _ = PacketOps.IsTransportChecksumValid(raw);

            var copy = (byte[])raw.Clone();
            _ = PacketOps.ApplyOutboundNat(copy, Constants.MitmProxyPort);
        }, iter: 1000, seed: "0123456789AB");
    }

    [Fact]
    public void Fuzz02_CsCheck_SniExtractor_ArbitraryBytes_NeverThrows()
    {
        Gen.Byte.Array[0, 512].Sample(raw =>
        {
            _ = SniExtractor.ExtractSni(raw);
            _ = SniExtractor.TryExtractSniStrict(raw, out _, out _);
        }, iter: 1000, seed: "0123456789CD");
    }

    // =========================================================================
    // HELPERS & STUBS
    // =========================================================================

    private static byte[] ReadAllBytesShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var buf = new byte[fs.Length];
        fs.ReadExactly(buf);
        return buf;
    }

    private static void CollectPageNonces(string dir, HashSet<string> target)
    {
        foreach (var file in Directory.GetFiles(dir, "verdict_shard_*.mgdb"))
        {
            var raw = ReadAllBytesShared(file);
            for (int off = 0; off + Constants.VerdictPageSizeBytes <= raw.Length; off += Constants.VerdictPageSizeBytes)
            {
                if (raw[off] == (byte)'M' && raw[off + 1] == (byte)'G')
                    target.Add(Convert.ToHexString(raw.AsSpan(off + 4, 12)));
            }
        }
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task WaitForPortOpenAsync(int port, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                using var probe = new TcpClient();
                await probe.ConnectAsync(IPAddress.Loopback, port, ct);
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(20, ct);
            }
        }
    }

    private static string BuildPostRequest(int port, string path, string token, string jsonBody)
    {
        var byteLen = Encoding.UTF8.GetByteCount(jsonBody);
        return $"POST {path} HTTP/1.1\r\n" +
               $"Host: 127.0.0.1:{port}\r\n" +
               $"Authorization: Bearer {token}\r\n" +
               $"Content-Type: application/json\r\n" +
               $"Content-Length: {byteLen}\r\n\r\n" +
               jsonBody;
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        await using var stream = client.GetStream();
        var reqBytes = Encoding.UTF8.GetBytes(rawRequest);
        await stream.WriteAsync(reqBytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        int read;
        while ((read = await stream.ReadAsync(buf)) > 0)
            ms.Write(buf, 0, read);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static string ExtractHttpBody(string rawResponse)
    {
        var idx = rawResponse.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        return idx >= 0 ? rawResponse[(idx + 4)..] : string.Empty;
    }

    private sealed class NullReturningStage : IPipelineStage
    {
        public string Name => "NullStage";
        public int Order => 1;
        public StageOutcome Process(PipelineContext ctx, CancellationToken ct) => null!;
    }

    private sealed class InternalTimeoutStage : IPipelineStage
    {
        public string Name => "TimeoutStage";
        public int Order => 1;
        public StageOutcome Process(PipelineContext ctx, CancellationToken ct) =>
            throw new OperationCanceledException("internal stage timeout");
    }

    private sealed class StubReputationProvider(string path, string publisher, bool validSig) : IProcessReputationProvider
    {
        public string? GetImagePath(uint pid) => path;
        public string? GetSignerPublisher(string imagePath) => publisher;
        public bool? IsSignatureValid(string imagePath) => validSig;
    }
}
