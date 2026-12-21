namespace Magen.Tests;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Division 7 Hardening, UI Alignment, MAGEN-R2 Recovery,
/// Audit Chain, and Packaging Verification Suite (QA Reports 07, 20, 21, 22).
/// </summary>
public sealed class Wave29Division7SecurityAndPackagingTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen32_div7_{Guid.NewGuid():N}");

    public Wave29Division7SecurityAndPackagingTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* best-effort */ }
    }

    private string SubDir(string name)
    {
        var d = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(d);
        return d;
    }

    // ── [R07-P0-01] PUT /api/config requires password unlock for relaxation, allows tightening ──
    [Fact]
    public async Task R07_P0_01_PutConfig_BlocksRelaxationWithoutPasswordUnlock_AllowsTighteningAndUnlockedRelax()
    {
        var dir = SubDir("r07_01");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        var (setupOk, _, _) = store.SetupPassword("MagenSecret!2026", "trustee@example.org");
        Assert.True(setupOk);

        var port = GetFreeLoopbackPort();
        var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "ui-session.token"),
            secretStore: store,
            configEncryptionKey32: store.TryGetOrCreateConfigEncryptionKey32());

        // Seed initial intensity = 75
        Assert.True(api.ApplyConfig("""{"intensity":75,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""").Ok);

        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            // 1. Relaxation (75 -> 0) with ONLY X-Magen-Token MUST be rejected with 403 requiresUnlock
            var relaxResp = await SendRawHttpAsync(port, "PUT", "/api/config",
                """{"intensity":0,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""",
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("403 Forbidden", relaxResp);
            Assert.Contains("requiresUnlock", relaxResp);

            // 2. Upward tightening (75 -> 90) with X-Magen-Token succeeds (One-Way Ratchet)
            var tightenResp = await SendRawHttpAsync(port, "PUT", "/api/config",
                """{"intensity":90,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""",
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("200 OK", tightenResp);

            // 3. Unlock with wrong password -> 403
            var badUnlock = await SendRawHttpAsync(port, "POST", "/api/auth/unlock",
                """{"password":"WrongPassword!"}""",
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("403 Forbidden", badUnlock);

            // 4. Unlock with valid password -> 200 + unlockToken
            var okUnlock = await SendRawHttpAsync(port, "POST", "/api/auth/unlock",
                """{"password":"MagenSecret!2026"}""",
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("200 OK", okUnlock);
            var unlockJson = okUnlock[(okUnlock.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];
            using var unlockDoc = JsonDocument.Parse(unlockJson);
            var unlockTok = unlockDoc.RootElement.GetProperty("unlockToken").GetString()!;
            Assert.False(string.IsNullOrWhiteSpace(unlockTok));

            // 5. Relaxation (90 -> 45) WITH X-Magen-Unlock -> 200 OK
            var unlockedRelax = await SendRawHttpAsync(port, "PUT", "/api/config",
                """{"intensity":45,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""",
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken, ["X-Magen-Unlock"] = unlockTok });
            Assert.Contains("200 OK", unlockedRelax);
        }
        finally
        {
            cts.Cancel();
            await api.StopAsync(CancellationToken.None);
        }
    }

    // ── [R07-P0-02] Zero Plaintext Downgrade + TamperFallback Intensity=100 ──
    [Fact]
    public void R07_P0_02_LoadConfigJson_RejectsPlaintextDowngrade_AndLocksToIntensity100OnTamperOrDelete()
    {
        var dir = SubDir("r07_02");
        var cfgPath = Path.Combine(dir, "dynamic-filtering.json");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        store.SetupPassword("MagenSecret!2026", "trustee@example.org");
        var key = store.TryGetOrCreateConfigEncryptionKey32()!;

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: key);

        // 1. Plaintext injection attack -> MUST be rejected and fall back to Intensity = 100
        File.WriteAllText(cfgPath, """{"intensity":0,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024}}""");
        var loadedPlain = api.LoadConfigJson();
        using (var doc = JsonDocument.Parse(loadedPlain))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());

        // 2. Post-init deletion attack -> MUST fall back to Intensity = 100
        File.Delete(cfgPath);
        var loadedDeleted = api.LoadConfigJson();
        using (var doc = JsonDocument.Parse(loadedDeleted))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());

        // 3. Audit chain must have recorded tamper events and remain cryptographically valid
        var (valid, count, err) = api.AuditChain.VerifyChain();
        Assert.True(valid, err);
        Assert.True(count >= 2);
    }

    // ── [R07-P0-03] Static UI Serving + Strict CSP + CSRF Meta Injection + /api/calibration-profile ──
    [Fact]
    public async Task R07_P0_03_LoopbackConfigApi_ServesUnifiedUiWithCsp_And7TierCalibrationProfile()
    {
        var dir = SubDir("r07_03");
        var port = GetFreeLoopbackPort();
        var repoRoot = FindRepoRoot();
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            uiDirectoryOverride: Path.Combine(repoRoot, "ui"),
            calibrationFileOverride: Path.Combine(repoRoot, "artifacts", "modesty-calibration-0-100.json"));

        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            var htmlResp = await SendRawHttpAsync(port, "GET", "/", null, null);
            Assert.Contains("200 OK", htmlResp);
            Assert.Contains("Content-Security-Policy: default-src 'self'", htmlResp);
            Assert.Contains("X-Frame-Options: DENY", htmlResp);
            // CRIT-01 (Wave 01): static HTML must NEVER embed session token or magen-csrf meta tag
            Assert.DoesNotContain("magen-csrf", htmlResp, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(api.SessionToken, htmlResp, StringComparison.Ordinal);
            Assert.Contains("/styles.css", htmlResp);
            Assert.Contains("/app.js", htmlResp);

            var jsResp = await SendRawHttpAsync(port, "GET", "/app.js", null, null);
            Assert.Contains("200 OK", jsResp);
            Assert.Contains("/api/calibration-profile", jsResp);

            var calResp = await SendRawHttpAsync(port, "GET", "/api/calibration-profile", null,
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("200 OK", calResp);
            var calBody = calResp[(calResp.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];
            using var calDoc = JsonDocument.Parse(calBody);
            Assert.Equal(7, calDoc.RootElement.GetProperty("tiers").GetArrayLength());

            var statusResp = await SendRawHttpAsync(port, "GET", "/api/status", null,
                new Dictionary<string, string> { ["X-Magen-Token"] = api.SessionToken });
            Assert.Contains("200 OK", statusResp);
            Assert.Contains("\"version\": \"3.7.3\"", statusResp);
            Assert.Contains("MAGEN-R2", statusResp);
        }
        finally
        {
            cts.Cancel();
            await api.StopAsync(CancellationToken.None);
        }
    }

    // ── [R07-P0-04] VerifySignedResetToken survives paste typo up to 5 attempts before TryRemove ──
    [Fact]
    public void R07_P0_04_VerifySignedResetToken_SurvivesPasteTypo_AndConsumesOnlyOnValidSignature()
    {
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var verifier = new RsaRecoveryChallengeVerifier(pubPem);
        var emailHash = DpapiMachineSecretStore.HashEmailHex("trustee@example.org");
        var challenge = verifier.IssueChallengeV2("trustee@example.org", "PC-TEST-01");
        Assert.StartsWith("MAGEN-R2.", challenge, StringComparison.Ordinal);

        // Decrypt RSA-OAEP payload with server private key -> verify embedded trustee email
        var b64 = challenge["MAGEN-R2.".Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        var decrypted = Encoding.UTF8.GetString(rsa.Decrypt(Convert.FromBase64String(b64), RSAEncryptionPadding.OaepSHA256));
        Assert.Contains("trustee@example.org", decrypted);
        Assert.Contains("PC-TEST-01", decrypted);

        var sig = rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var goodToken = Convert.ToBase64String(sig).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        // Simulate 2 accidental paste typos — challenge MUST NOT be destroyed!
        Assert.False(verifier.VerifySignedResetToken(challenge, "INVALID_TYPO_1", emailHash));
        Assert.False(verifier.VerifySignedResetToken(challenge, goodToken[..^3], emailHash));

        // Third attempt with valid token MUST SUCCEED
        Assert.True(verifier.VerifySignedResetToken(challenge, goodToken, emailHash));

        // Replay after successful consumption MUST FAIL
        Assert.False(verifier.VerifySignedResetToken(challenge, goodToken, emailHash));
    }

    // ── [R07-P0-05] Code.gs Hardening: LockService, Global Quota, MAGEN-R2, Zero Open R1 Oracle ──
    [Fact]
    public void R07_P0_05_RecoveryPortalCodeGs_EnforcesLockService_DailyQuota_AndMagenR2()
    {
        var repoRoot = FindRepoRoot();
        var codeGs = File.ReadAllText(Path.Combine(repoRoot, "recovery-portal", "apps-script", "Code.gs"));

        Assert.Contains("LockService.getScriptLock()", codeGs, StringComparison.Ordinal);
        Assert.Contains("MAGEN-R2.", codeGs, StringComparison.Ordinal);
        Assert.Contains("MAX_DAILY_EMAILS", codeGs, StringComparison.Ordinal);
        Assert.Contains("MAGEN_PORTAL_HMAC_SECRET", codeGs, StringComparison.Ordinal);
    }

    // ── [R07-P1-01] & [R07-P2-01] HKDF Domain Separation + Tamper-Evident HMAC Audit Chain ──
    [Fact]
    public void R07_P1_P2_HkdfDomainSeparation_AndTamperEvidentAuditChain()
    {
        var dir = SubDir("hkdf_audit");
        var store = new DpapiMachineSecretStore(dir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
        var cfgKey = store.TryGetOrCreateConfigEncryptionKey32()!;
        var auditKey = store.TryGetOrCreateAuditHmacKey32()!;

        Assert.Equal(32, cfgKey.Length);
        Assert.Equal(32, auditKey.Length);
        Assert.False(cfgKey.SequenceEqual(auditKey), "MGC2 config key and Audit HMAC key must be cryptographically separate via HKDF.");

        var chainPath = Path.Combine(dir, "audit-chain.jsonl");
        var chain = new TamperEvidentAuditChain(auditKey, chainPath);
        chain.Append("AUTH", "unlock-failed", "attempt 1");
        chain.Append("CONFIG", "config-updated", "intensity=85");

        var (ok, count, err) = chain.VerifyChain();
        Assert.True(ok, err);
        Assert.Equal(2, count);

        // Tamper with persisted file on disk -> reload must detect invalid HMAC!
        var tampered = File.ReadAllText(chainPath).Replace("intensity=85", "intensity=00");
        File.WriteAllText(chainPath, tampered);
        var reloaded = new TamperEvidentAuditChain(auditKey, chainPath);
        var (okAfterTamper, _, tamperErr) = reloaded.VerifyChain();
        Assert.False(okAfterTamper);
        Assert.Contains("Invalid HMAC", tamperErr);
    }

    // ── [R20-P0-01] Unified UI is 100% Offline (Zero External CDNs / Google Fonts) ──
    [Fact]
    public void R20_P0_01_UnifiedUiAssets_HaveZeroExternalCdnDependencies()
    {
        var repoRoot = FindRepoRoot();
        foreach (var file in new[] { "index.html", "app.js", "styles.css" })
        {
            var content = File.ReadAllText(Path.Combine(repoRoot, "ui", file));
            Assert.DoesNotContain("fonts.googleapis.com", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cdn.jsdelivr.net", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("unpkg.com", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cdnjs.cloudflare.com", content, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static int GetFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private static async Task<string> SendRawHttpAsync(
        int port, string method, string path, string? body, Dictionary<string, string>? headers)
    {
        using var tcp = new TcpClient();
        for (var attempt = 0; attempt < 10; attempt++)
        {
            try { await tcp.ConnectAsync(IPAddress.Loopback, port); break; }
            catch (SocketException) when (attempt < 9) { await Task.Delay(30); }
        }
        await using var stream = tcp.GetStream();
        var bodyBytes = string.IsNullOrEmpty(body) ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(body);
        var sb = new StringBuilder();
        sb.Append($"{method} {path} HTTP/1.1\r\n");
        sb.Append($"Host: 127.0.0.1:{port}\r\n");
        if (headers is not null)
            foreach (var kv in headers)
                sb.Append($"{kv.Key}: {kv.Value}\r\n");
        if (bodyBytes.Length > 0)
        {
            sb.Append("Content-Type: application/json\r\n");
            sb.Append($"Content-Length: {bodyBytes.Length}\r\n");
        }
        sb.Append("Connection: close\r\n\r\n");
        var head = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(head);
        if (bodyBytes.Length > 0) await stream.WriteAsync(bodyBytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        await stream.CopyToAsync(ms);
        return Encoding.UTF8.GetString(ms.ToArray());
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
