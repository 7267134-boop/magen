namespace Magen.Tests.Wave12;

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Wave 12 (SCR-20261223-12) — Track C:
/// MED-21 (ExclusiveAddressUse + port-bind retry/backoff without crashing Host + EnsureSystemOnlyFile),
/// MED-23 (Full _auditChain logging on /api/auth/* + CryptographicException/ArgumentException -> HTTP 400),
/// MED-24 (Real GET /api/status health & interceptionMode, EvaluateReadOnlyDryRun dot-boundary + real
///         TextScoringEngine, Ed25519 signature verification & fallback in LoadCalibrationProfileJson),
/// MED-25 (Fail-closed refusal of silent plaintext ApplyConfig + 16-thread /api/auth/setup race under _writeLock).
/// </summary>
public sealed class Wave12_AgentC_LoopbackApiResilienceAndDiagnosticsTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen_w12c_{Guid.NewGuid():N}");

    public Wave12_AgentC_LoopbackApiResilienceAndDiagnosticsTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private sealed class FakeInterceptionEngine : IInterceptionEngine
    {
        public bool IsActivelyRoutingTraffic { get; set; }
        public Task StartAsync(CancellationToken ct) => Task.CompletedTask;
        public Task StopAsync() => Task.CompletedTask;
    }

    private static DpapiMachineSecretStore CreateSecretStore(string dir)
        => new(dir, protect: (b, _) => (byte[])b.Clone(), unprotect: (b, _) => (byte[])b.Clone(), applyAcl: false);

    private static string ValidConfigJson(int intensity = 65, string[]? wl = null, string[]? bl = null)
        => JsonSerializer.Serialize(new
        {
            intensity,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 512 },
            whitelist = wl ?? Array.Empty<string>(),
            blacklist = bl ?? Array.Empty<string>()
        });

    // ── MED-21: Port contention retry + graceful non-crashing recovery ──

    [Fact]
    public async Task Med21_ExecuteAsync_PortOccupiedPermanently_DoesNotThrowAndAuditsFailure()
    {
        using var squatter = new TcpListener(IPAddress.Loopback, 0);
        squatter.Start();
        int occupiedPort = ((IPEndPoint)squatter.LocalEndpoint).Port;

        var dir = Path.Combine(_tempRoot, "med21_perm");
        Directory.CreateDirectory(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = occupiedPort, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            bindMaxAttempts: 3,
            bindBaseDelayMs: 15);

        // Must NOT throw SocketException or crash the Host!
        await api.StartAsync(CancellationToken.None);
        if (api.ExecuteTask is not null)
            await api.ExecuteTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.False(api.IsListening);
        Assert.False(string.IsNullOrWhiteSpace(api.LastBindError));
        Assert.Contains(api.AuditChain.GetRecent(20), e => e.Action == "loopback-bind-failed");
        await api.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Med21_ExecuteAsync_PortReleasedDuringBackoff_BindsSuccessfullyOnRetry()
    {
        var squatter = new TcpListener(IPAddress.Loopback, 0);
        squatter.Start();
        int port = ((IPEndPoint)squatter.LocalEndpoint).Port;

        var dir = Path.Combine(_tempRoot, "med21_retry");
        Directory.CreateDirectory(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            bindMaxAttempts: 8,
            bindBaseDelayMs: 60);

        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);

        // Wait deterministically for the first bind attempt to fail before releasing the squatter
        var failDeadline = DateTime.UtcNow.AddSeconds(3);
        while (string.IsNullOrEmpty(api.LastBindError) && DateTime.UtcNow < failDeadline)
            await Task.Delay(15, TestContext.Current.CancellationToken);
        Assert.False(string.IsNullOrEmpty(api.LastBindError));
        squatter.Stop();

        var deadline = DateTime.UtcNow.AddSeconds(4);
        while (!api.IsListening && DateTime.UtcNow < deadline)
            await Task.Delay(25, TestContext.Current.CancellationToken);

        Assert.True(api.IsListening, $"Expected LoopbackConfigApi to recover and bind port {port} after squatter released.");
        Assert.Null(api.LastBindError);

        cts.Cancel();
        await api.StopAsync(CancellationToken.None);
    }

    // ── MED-23: Full /api/auth/* audit trail + ArgumentException/CryptographicException -> HTTP 400 ──

    [Fact]
    public void Med23_HandleAuthRoute_AuditsAllAuthMutationsAndRecoveries()
    {
        var dir = Path.Combine(_tempRoot, "med23_audit");
        var store = CreateSecretStore(dir);
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            rsaRecovery: verifier,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        // 1. Setup
        var (s1, j1) = api.HandleAuthRoute("POST", "/api/auth/setup", """{"password":"StrongPassword!1","recoveryEmail":"admin@example.org"}""");
        Assert.Equal(200, s1);
        using var doc1 = JsonDocument.Parse(j1);
        string offlineKey = doc1.RootElement.GetProperty("offlineRecoveryKey").GetString()!;

        // 2. Duplicate setup -> 409 audited
        var (sDup, _) = api.HandleAuthRoute("POST", "/api/auth/setup", """{"password":"StrongPassword!1","recoveryEmail":"admin@example.org"}""");
        Assert.Equal(409, sDup);

        // 3. Change password (fail + succeed)
        var (sChFail, _) = api.HandleAuthRoute("POST", "/api/auth/change-password", """{"currentPassword":"WrongPassword!1","newPassword":"NewPassword!2"}""");
        Assert.Equal(403, sChFail);
        var (sChOk, _) = api.HandleAuthRoute("POST", "/api/auth/change-password", """{"currentPassword":"StrongPassword!1","newPassword":"NewPassword!2"}""");
        Assert.Equal(200, sChOk);

        // 4. Challenge + verify (fail + succeed)
        var (sChal, jChal) = api.HandleAuthRoute("POST", "/api/auth/recovery/challenge", "{}");
        Assert.Equal(200, sChal);
        string challenge = JsonDocument.Parse(jChal).RootElement.GetProperty("challengeCode").GetString()!;

        var (sVerFail, _) = api.HandleAuthRoute("POST", "/api/auth/recovery/verify",
            JsonSerializer.Serialize(new { challengeCode = challenge, resetToken = "invalid-sig", newPassword = "ResetPassword!3" }));
        Assert.Equal(403, sVerFail);

        var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var (sVerOk, _) = api.HandleAuthRoute("POST", "/api/auth/recovery/verify",
            JsonSerializer.Serialize(new { challengeCode = challenge, resetToken = sig, newPassword = "ResetPassword!3" }));
        Assert.Equal(200, sVerOk);

        // 5. Offline key (fail + succeed)
        var (sOffFail, _) = api.HandleAuthRoute("POST", "/api/auth/recovery/offline-key", """{"offlineRecoveryKey":"MAGEN-0000-0000-0000-0000","newPassword":"OfflinePass!4"}""");
        Assert.Equal(403, sOffFail);
        var (sOffOk, _) = api.HandleAuthRoute("POST", "/api/auth/recovery/offline-key",
            JsonSerializer.Serialize(new { offlineRecoveryKey = offlineKey, newPassword = "OfflinePass!4" }));
        Assert.Equal(200, sOffOk);

        var actions = api.AuditChain.GetRecent(50).Select(e => e.Action).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("setup-succeeded", actions);
        Assert.Contains("setup-conflict", actions);
        Assert.Contains("change-password-failed", actions);
        Assert.Contains("change-password-succeeded", actions);
        Assert.Contains("challenge-issued", actions);
        Assert.Contains("verify-failed", actions);
        Assert.Contains("verify-succeeded", actions);
        Assert.Contains("offline-key-failed", actions);
        Assert.Contains("offline-key-succeeded", actions);
        Assert.True(api.AuditChain.VerifyChain().Valid);
    }

    [Theory]
    [InlineData("bad|pipe@example.org")]
    [InlineData("user@evil|domain.org")]
    [InlineData("user\n@example.org")]
    public void Med23_SetupRoute_RejectsPipeAndControlCharsInRecoveryEmailWith400(string badEmail)
    {
        var dir = Path.Combine(_tempRoot, $"med23_pipe_{Guid.NewGuid():N}");
        var store = CreateSecretStore(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        var (status, body) = api.HandleAuthRoute("POST", "/api/auth/setup",
            JsonSerializer.Serialize(new { password = "StrongPassword!1", recoveryEmail = badEmail }));
        Assert.Equal(400, status);
        Assert.False(store.HasPassword());
        Assert.Contains("error", body);
    }

    // ── MED-24: Real /api/status, Dot-Boundary Dry-Run + TextScoringEngine, Signed Calibration ──

    [Fact]
    public void Med24_BuildStatusPayloadJson_ReflectsRealInterceptionAndHealthState()
    {
        var dir = Path.Combine(_tempRoot, "med24_status");
        var fakeEngine = new FakeInterceptionEngine { IsActivelyRoutingTraffic = false };
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            interceptionEngine: fakeEngine);

        // Inactive engine -> Degraded + Inactive
        using (var doc1 = JsonDocument.Parse(api.BuildStatusPayloadJson()))
        {
            Assert.Equal("Degraded", doc1.RootElement.GetProperty("status").GetString());
            Assert.Equal("Inactive", doc1.RootElement.GetProperty("interceptionMode").GetString());
            Assert.False(doc1.RootElement.GetProperty("activelyRouting").GetBoolean());
        }

        // Active engine -> Healthy + WfpAndSystemProxy
        fakeEngine.IsActivelyRoutingTraffic = true;
        using (var doc2 = JsonDocument.Parse(api.BuildStatusPayloadJson()))
        {
            Assert.Equal("Healthy", doc2.RootElement.GetProperty("status").GetString());
            Assert.Equal("WfpAndSystemProxy", doc2.RootElement.GetProperty("interceptionMode").GetString());
            Assert.True(doc2.RootElement.GetProperty("activelyRouting").GetBoolean());
        }
    }

    [Theory]
    [InlineData("bank.com", "bank.com", true)]
    [InlineData("sub.bank.com", "bank.com", true)]
    [InlineData("a.b.bank.com", "bank.com", true)]
    [InlineData("BANK.COM", "bank.com", true)]
    [InlineData("evilbank.com", "bank.com", false)]
    [InlineData("not-bank.com", "bank.com", false)]
    [InlineData("mybank.com", "bank.com", false)]
    [InlineData("bank.com.evil.org", "bank.com", false)]
    [InlineData("", "bank.com", false)]
    public void Med24_IsDomainOrSubdomain_EnforcesExactDotBoundary(string host, string rule, bool expected)
    {
        Assert.Equal(expected, LoopbackConfigApi.IsDomainOrSubdomain(host, rule));
    }

    [Fact]
    public void Med24_EvaluateReadOnlyDryRun_BlocksEvilbankNotWhitelistedAndScoresFlaggedSample()
    {
        var dir = Path.Combine(_tempRoot, "med24_dry");
        Directory.CreateDirectory(dir);
        var scorer = new TextScoringEngine(
            flaggedWords: new[] { "forbiddenword", "badterm", "explicititem", "blockedphrase", "adultcontent", "gamblingterm", "unsafeword", "prohibitedx" },
            thresholds: IntensityProfile.FromIntensity(95).ToFilteringThresholds());

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            textScoringEngine: scorer);

        Assert.True(api.ApplyConfig(ValidConfigJson(85, wl: new[] { "bank.com" })).Ok);

        // evilbank.com must NOT match bank.com whitelist!
        var evilJson = api.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new
        {
            url = "https://evilbank.com/login",
            sample = "forbiddenword badterm explicititem blockedphrase adultcontent gamblingterm unsafeword prohibitedx"
        }));
        using var evilDoc = JsonDocument.Parse(evilJson);
        Assert.Equal("Block (L2 Text Scoring)", evilDoc.RootElement.GetProperty("verdict").GetString());
        Assert.True(evilDoc.RootElement.GetProperty("textScore").GetProperty("hits").GetInt32() >= 3);

        // sub.bank.com DOES match bank.com whitelist
        var subJson = api.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new
        {
            url = "https://sub.bank.com/login",
            sample = "forbiddenword badterm explicititem"
        }));
        using var subDoc = JsonDocument.Parse(subJson);
        Assert.Equal("Allow (Personal Whitelist)", subDoc.RootElement.GetProperty("verdict").GetString());
    }

    [Fact]
    public void Med24_LoadCalibrationProfileJson_RejectsUnsignedOrInvalidSigAndUsesVerifiedFile()
    {
        var dir = Path.Combine(_tempRoot, "med24_cal");
        Directory.CreateDirectory(dir);
        var calPath = Path.Combine(dir, "custom-cal.json");
        var customJson = """{"qaVersion":"custom-verified-1.0","tiers":[{"tierIndex":1,"id":"custom"}]}""";
        File.WriteAllText(calPath, customJson, Encoding.UTF8);

        // 1. Missing .sig -> fail-safe fallback to embedded + audit TAMPER
        using (var apiUnsigned = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg1.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok1"),
            calibrationFileOverride: calPath,
            calibrationSigVerifier: (_, _) => true))
        {
            var res = apiUnsigned.LoadCalibrationProfileJson();
            Assert.DoesNotContain("custom-verified-1.0", res);
            Assert.Contains("3.7.3-unified", res);
            Assert.Contains(apiUnsigned.AuditChain.GetRecent(10), e => e.Action == "calibration-signature-missing");
        }

        // 2. Invalid .sig -> fail-safe fallback + audit TAMPER
        File.WriteAllBytes(calPath + ".sig", new byte[64]);
        using (var apiBadSig = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg2.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok2"),
            calibrationFileOverride: calPath,
            calibrationSigVerifier: (_, _) => false))
        {
            var res = apiBadSig.LoadCalibrationProfileJson();
            Assert.DoesNotContain("custom-verified-1.0", res);
            Assert.Contains(apiBadSig.AuditChain.GetRecent(10), e => e.Action == "calibration-signature-invalid");
        }

        // 3. Valid .sig -> loads verified JSON
        using (var apiGoodSig = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg3.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok3"),
            calibrationFileOverride: calPath,
            calibrationSigVerifier: (sig, raw) => sig.Length == 64 && raw.Length > 0))
        {
            var res = apiGoodSig.LoadCalibrationProfileJson();
            Assert.Contains("custom-verified-1.0", res);
        }
    }

    // ── MED-25: Fail-closed plaintext refusal + 16-thread /api/auth/setup race ──

    [Fact]
    public void Med25_ApplyConfig_ProductionCtorRefusesPlaintextWriteWhenKeyNull()
    {
        var dir = Path.Combine(_tempRoot, "med25_prod");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");

        // Public DI constructor sets requireConfigEncryption: true even with secretStore == null!
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance);

        var (ok, err) = api.ApplyConfig(ValidConfigJson());
        Assert.False(ok);
        Assert.Contains("refusing plaintext", err!, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(cfgPath));
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "plaintext-write-blocked");
    }

    [Fact]
    public void Med25_ApplyConfig_RefusesPlaintextDowngradeWhenExistingFileIsMgc2()
    {
        var dir = Path.Combine(_tempRoot, "med25_downgrade");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");

        // Write MGC2 encrypted config first
        using (var encryptedApi = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok1"),
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32)))
        {
            Assert.True(encryptedApi.ApplyConfig(ValidConfigJson(70)).Ok);
        }

        // Now construct an instance without encryption key -> must refuse overwriting MGC2 with plaintext!
        using var keylessApi = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok2"),
            configEncryptionKey32: null);

        var (ok, err) = keylessApi.ApplyConfig(ValidConfigJson(30));
        Assert.False(ok);
        Assert.Contains("refusing plaintext", err!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("MGC2"u8.ToArray(), File.ReadAllBytes(cfgPath)[..4]);
    }

    [Fact]
    public async Task Med25_HandleAuthRoute_16ThreadSetupRace_ExactlyOneWinnerAnd15Conflicts()
    {
        var dir = Path.Combine(_tempRoot, "med25_race");
        var store = CreateSecretStore(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        using var startGate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
        {
            startGate.Wait();
            return api.HandleAuthRoute("POST", "/api/auth/setup",
                JsonSerializer.Serialize(new { password = $"StrongPass!{i:00}", recoveryEmail = $"u{i}@example.org" }));
        })).ToArray();

        startGate.Set();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.StatusCode == 200));
        Assert.Equal(15, results.Count(r => r.StatusCode == 409));
        Assert.True(store.HasPassword());
        Assert.True(api.AuditChain.VerifyChain().Valid);
    }

    // ── Extended MED-24: Real Ed25519 verification of production artifacts/modesty-calibration-0-100.json ──

    [Fact]
    public void Med24_Ed25519SignatureVerifier_VerifiesRfc8032VectorAndRejectsTamperAndSmallOrderKeys()
    {
        // RFC 8032 §7.1 TEST 1 (empty message)
        byte[] pub1 = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig1 = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        Assert.True(Ed25519SignatureVerifier.Verify(pub1, sig1, Array.Empty<byte>()));
        // Flip 1 bit in signature -> reject
        var badSig = (byte[])sig1.Clone();
        badSig[0] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.Verify(pub1, badSig, Array.Empty<byte>()));
        // Non-empty message with empty-message signature -> reject
        Assert.False(Ed25519SignatureVerifier.Verify(pub1, sig1, new byte[] { 0x72 }));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        byte[] pub2 = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        byte[] sig2 = Convert.FromHexString("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        Assert.True(Ed25519SignatureVerifier.Verify(pub2, sig2, new byte[] { 0x72 }));
        Assert.False(Ed25519SignatureVerifier.Verify(pub2, sig2, new byte[] { 0x73 }));

        // Small-order torsion public key (Identity point y=1, x=0) -> MUST be rejected!
        var identityPub = new byte[32];
        identityPub[0] = 1;
        var zeroSig = new byte[64];
        zeroSig[0] = 1;
        Assert.False(Ed25519SignatureVerifier.Verify(identityPub, zeroSig, Array.Empty<byte>()));
    }

    [Theory]
    [InlineData("GET", "/api/auth/setup", 405)]
    [InlineData("PUT", "/api/auth/setup", 405)]
    [InlineData("DELETE", "/api/auth/unlock", 405)]
    [InlineData("POST", "/api/auth/status", 405)]
    [InlineData("POST", "/api/auth/nonexistent", 404)]
    public void Med23_HandleAuthRoute_RejectsDisallowedMethodsAndUnknownPaths(string method, string path, int expectedStatus)
    {
        var dir = Path.Combine(_tempRoot, $"med23_meth_{Guid.NewGuid():N}");
        var store = CreateSecretStore(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        var (status, _) = api.HandleAuthRoute(method, path, "{}");
        Assert.Equal(expectedStatus, status);
    }

    [Theory]
    [InlineData("{not-json")]
    [InlineData("[1,2,3]")]
    [InlineData("null")]
    public void Med23_HandleAuthRoute_MalformedJsonReturnsClean400(string badJson)
    {
        var dir = Path.Combine(_tempRoot, $"med23_badjson_{Guid.NewGuid():N}");
        var store = CreateSecretStore(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        var (status, _) = api.HandleAuthRoute("POST", "/api/auth/setup", badJson);
        Assert.Equal(400, status);
    }

    [Theory]
    [InlineData("example.com", "example.com", true)]
    [InlineData("www.example.com", "example.com", true)]
    [InlineData("deep.sub.example.com", "example.com", true)]
    [InlineData("example.com.", "example.com", true)]
    [InlineData("example.com", ".example.com", true)]
    [InlineData("badexample.com", "example.com", false)]
    [InlineData("x-example.com", "example.com", false)]
    [InlineData("example.com.attacker.net", "example.com", false)]
    [InlineData("example.co", "example.com", false)]
    [InlineData("example.com", "", false)]
    public void Med24_IsDomainOrSubdomain_BoundaryMatrix(string host, string rule, bool expected)
    {
        Assert.Equal(expected, LoopbackConfigApi.IsDomainOrSubdomain(host, rule));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(75)]
    [InlineData(100)]
    public void Med24_EvaluateReadOnlyDryRun_CleanSampleReturnsInspectWithConfiguredIntensity(int intensity)
    {
        var dir = Path.Combine(_tempRoot, $"med24_clean_{intensity}");
        Directory.CreateDirectory(dir);
        var scorer = new TextScoringEngine(
            flaggedWords: new[] { "casino", "gambling" },
            thresholds: IntensityProfile.FromIntensity(intensity).ToFilteringThresholds());
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            textScoringEngine: scorer);

        Assert.True(api.ApplyConfig(ValidConfigJson(intensity)).Ok);
        var res = api.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new { url = "https://clean.example.org/about", sample = "Hello world weather forecast today" }));
        using var doc = JsonDocument.Parse(res);
        Assert.Equal($"Inspect (Intensity={intensity})", doc.RootElement.GetProperty("verdict").GetString());
        Assert.Equal(0, doc.RootElement.GetProperty("textScore").GetProperty("hits").GetInt32());
    }

    [Fact]
    public void Med24_BuildStatusPayloadJson_ReportsDegradedWhenPasswordSetWithoutConfigKey()
    {
        var dir = Path.Combine(_tempRoot, "med24_nokey");
        var store = CreateSecretStore(dir);
        store.SavePassword("StrongPass!99");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: null);

        using var doc = JsonDocument.Parse(api.BuildStatusPayloadJson());
        Assert.Equal("Degraded", doc.RootElement.GetProperty("status").GetString());
        Assert.Contains("config-encryption-key-unavailable", doc.RootElement.GetProperty("degradedReasons").EnumerateArray().Select(x => x.GetString()));
    }

    [Fact]
    public void Med23_HandleAuthRoute_OversizedEmailInSetupReturnsClean400AndAudits()
    {
        var dir = Path.Combine(_tempRoot, "med23_oversized_api");
        var store = CreateSecretStore(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        var huge = new string('z', 140) + "@example.org";
        var (status, _) = api.HandleAuthRoute("POST", "/api/auth/setup",
            JsonSerializer.Serialize(new { password = "StrongPassword!1", recoveryEmail = huge }));
        Assert.Equal(400, status);
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "setup-failed");
    }

    // ── Shabbat Council Hardening Tests (Live TCP Loopback + Ed25519 Edge Cases + DryRun UNWIRED + Status) ──

    [Fact]
    public void Med24_Ed25519_RejectsMalleableSGreaterOrEqualL_AndWrongLengthsAndNulls()
    {
        var pub = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var sig = Convert.FromHexString(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        Assert.True(Ed25519SignatureVerifier.Verify(pub, sig, Array.Empty<byte>()));

        Assert.False(Ed25519SignatureVerifier.Verify(pub[..31], sig, Array.Empty<byte>()));
        Assert.False(Ed25519SignatureVerifier.Verify(pub, sig[..63], Array.Empty<byte>()));

        var malleableSig = (byte[])sig.Clone();
        var orderL = Convert.FromHexString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        Buffer.BlockCopy(orderL, 0, malleableSig, 32, 32);
        Assert.False(Ed25519SignatureVerifier.Verify(pub, malleableSig, Array.Empty<byte>()));

        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sig, Encoding.UTF8.GetBytes("forged")));
    }

    [Fact]
    public void Med24_LoadCalibrationProfileJson_RejectsTruncatedSigAndOversizedJson()
    {
        var dir = Path.Combine(_tempRoot, "med24_cal_sizes");
        Directory.CreateDirectory(dir);
        var calPath = Path.Combine(dir, "cal.json");
        File.WriteAllText(calPath, "{\"qaVersion\":\"tampered\"}");
        File.WriteAllBytes(calPath + ".sig", new byte[16]);

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            calibrationFileOverride: calPath);
        var res = api.LoadCalibrationProfileJson();
        Assert.Contains("3.7.3-unified", res);
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "calibration-signature-invalid");
    }

    [Fact]
    public void Med24_EvaluateReadOnlyDryRun_ReportsUnwiredWhenScorerNull_AndGrayEscalateAndBlacklistDotBoundary()
    {
        var dir = Path.Combine(_tempRoot, "med24_dryrun_unwired");
        Directory.CreateDirectory(dir);
        using var unwiredApi = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            textScoringEngine: null);

        var unwiredRes = unwiredApi.EvaluateReadOnlyDryRun(
            JsonSerializer.Serialize(new { url = "https://example.org", sample = "some text" }));
        using (var doc = JsonDocument.Parse(unwiredRes))
        {
            Assert.Equal("UNWIRED", doc.RootElement.GetProperty("textScore").GetProperty("directive").GetString());
            Assert.Contains("UNWIRED", doc.RootElement.GetProperty("layers").GetProperty("l2").GetString()!, StringComparison.Ordinal);
        }

        var cfgWithBl = ValidConfigJson(60).Replace("\"blacklist\":[]", "\"blacklist\":[\"bad.com\"]");
        Assert.True(unwiredApi.ApplyConfig(cfgWithBl).Ok);

        var subBl = unwiredApi.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new { url = "https://sub.bad.com/x", sample = "" }));
        Assert.Contains("Personal Blacklist", subBl);
        var decoyBl = unwiredApi.EvaluateReadOnlyDryRun(JsonSerializer.Serialize(new { url = "https://evilbad.com/x", sample = "" }));
        Assert.DoesNotContain("Personal Blacklist", decoyBl);
    }

    [Fact]
    public void Med24_BuildStatusPayloadJson_ReportsUnwiredAndDegradedOnCorruptAuditChain()
    {
        var dir = Path.Combine(_tempRoot, "med24_status_degraded");
        Directory.CreateDirectory(dir);
        var auditPath = Path.Combine(dir, "audit.jsonl");
        File.WriteAllText(auditPath, "{\"seq\":1,\"prevHash\":\"WRONG\",\"hash\":\"TAMPERED\"}\n");
        var auditChain = new TamperEvidentAuditChain(persistPath: auditPath);

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            auditChain: auditChain,
            interceptionEngine: null);

        var json = api.BuildStatusPayloadJson();
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("Degraded", doc.RootElement.GetProperty("status").GetString());
        Assert.Equal("Unwired", doc.RootElement.GetProperty("interceptionMode").GetString());
        Assert.False(doc.RootElement.GetProperty("auditChainValid").GetBoolean());
        Assert.Contains(
            doc.RootElement.GetProperty("degradedReasons").EnumerateArray().Select(e => e.GetString()!),
            r => r.StartsWith("audit-chain-invalid:", StringComparison.Ordinal));
    }

    [Fact]
    public void Med23_RecoveryVerify_ReturnsHttp429WhenLockedOut()
    {
        var dir = Path.Combine(_tempRoot, "med23_rec_429");
        var store = CreateSecretStore(dir);
        store.SavePassword("CorrectPassword!1");
        for (int i = 0; i < 3; i++) store.RecordFailedAttempt();
        Assert.True(store.IsLockedOut(out _));

        using var rsa = RSA.Create(2048);
        var recVerifier = new RsaRecoveryChallengeVerifier(rsa.ExportRSAPublicKeyPem());
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            rsaRecovery: recVerifier,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32));

        var (code, body) = api.HandleAuthRoute("POST", "/api/auth/recovery/verify",
            JsonSerializer.Serialize(new { challengeCode = "MGN2-TEST", unlockCode = "123456", newPassword = "NewStrongPassword!2" }));
        Assert.Equal(429, code);
        Assert.Contains("too many failed attempts", body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Med21_Med23_LiveLoopbackTcpRoundTrip_StatusAndAuthMalformedPayloadReturnHttpJson()
    {
        int port;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        var dir = Path.Combine(_tempRoot, "med21_live_tcp");
        var store = CreateSecretStore(dir);
        var tokPath = Path.Combine(dir, "ui-session.token");
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: tokPath,
            secretStore: store,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            bindMaxAttempts: 3,
            bindBaseDelayMs: 10);

        await api.StartAsync(CancellationToken.None);
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (!api.IsListening && sw.ElapsedMilliseconds < 2000)
                await Task.Delay(15, TestContext.Current.CancellationToken);
            Assert.True(api.IsListening);
            Assert.True(File.Exists(tokPath));

            var token = File.ReadAllText(tokPath).Trim();
            using var http = new System.Net.Http.HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
            http.DefaultRequestHeaders.Add("X-Magen-Token", token);

            var statusResp = await http.GetAsync("/api/status", TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            var statusBody = await statusResp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            using (var sdoc = JsonDocument.Parse(statusBody)) Assert.Equal("3.7.3", sdoc.RootElement.GetProperty("version").GetString());

            using var badContent = new System.Net.Http.StringContent(
                JsonSerializer.Serialize(new { password = "ValidPassword!1", recoveryEmail = "bad|pipe@example.com" }),
                Encoding.UTF8, "application/json");
            var badResp = await http.PostAsync("/api/auth/setup", badContent, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
            var badBody = await badResp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.Contains("|", badBody);
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
        Assert.False(api.IsListening);
    }

    [Fact]
    public void Med24_LoadCalibrationProfileJson_RejectsOversizedOver1Mb_ZeroByte_AndPinnedEd25519Tamper()
    {
        var dir = Path.Combine(_tempRoot, "med24_size_fallback");
        Directory.CreateDirectory(dir);
        var oversizedPath = Path.Combine(dir, "oversized.json");
        var zeroPath = Path.Combine(dir, "zero.json");
        var validPath = Path.Combine(dir, "valid.json");

        File.WriteAllBytes(oversizedPath, new byte[(1024 * 1024) + 1]);
        File.WriteAllBytes(oversizedPath + ".sig", new byte[64]);
        File.WriteAllBytes(zeroPath, Array.Empty<byte>());
        File.WriteAllBytes(zeroPath + ".sig", new byte[64]);

        var validJson = """{"qaVersion":"3.7.3-candidate2","tiers":[]}""";
        File.WriteAllText(validPath, validJson);
        File.WriteAllBytes(validPath + ".sig", new byte[64]);

        var audit = new TamperEvidentAuditChain();
        using var apiOver = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = Path.Combine(dir, "cfg1.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok1"),
            auditChain: audit,
            calibrationFileOverride: oversizedPath,
            calibrationSigVerifier: (_, _) => true);
        Assert.Contains("3.7.3-unified", apiOver.LoadCalibrationProfileJson());

        using var apiZero = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = Path.Combine(dir, "cfg2.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok2"),
            auditChain: audit,
            calibrationFileOverride: zeroPath,
            calibrationSigVerifier: (_, _) => true);
        Assert.Contains("3.7.3-unified", apiZero.LoadCalibrationProfileJson());

        // Real pinned Ed25519 verifier (calibrationSigVerifier: null) rejects tampered/forged sig fail-closed
        using var apiPinned = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = Path.Combine(dir, "cfg3.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok3"),
            auditChain: audit,
            calibrationFileOverride: validPath,
            calibrationSigVerifier: null);
        Assert.Contains("3.7.3-unified", apiPinned.LoadCalibrationProfileJson());
        Assert.True(audit.VerifyChain().Valid);
    }

    [Fact]
    public void Med24_EvaluateReadOnlyDryRun_SchemelessUrlHostParsing_AndRealScoringThreshold()
    {
        var dir = Path.Combine(_tempRoot, "med24_schemeless");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");
        File.WriteAllText(cfgPath, """{"intensity":65,"whitelist":["bank.com"],"blacklist":["bad.example"]}""");

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            textScoringEngine: new TextScoringEngine());

        using var wlDoc = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"bank.com/login/step2","sample":""}"""));
        Assert.Equal("Allow (Personal Whitelist)", wlDoc.RootElement.GetProperty("verdict").GetString());

        using var lookalikeDoc = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"evilbank.com/login","sample":""}"""));
        Assert.DoesNotContain("Whitelist", lookalikeDoc.RootElement.GetProperty("verdict").GetString() ?? "");

        using var blDoc = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"sub.bad.example/page","sample":""}"""));
        Assert.Equal("Block (Personal Blacklist)", blDoc.RootElement.GetProperty("verdict").GetString());
    }

    [Fact]
    public async Task Med25_LoopbackConfigApi_ConcurrentPutConfigAndAuthMutations_MaintainAuditAndMgc2Integrity()
    {
        var dir = Path.Combine(_tempRoot, "med25_mixed_stress");
        Directory.CreateDirectory(dir);
        var cfgPath = Path.Combine(dir, "cfg.json");
        var store = new DpapiMachineSecretStore(dir: Path.Combine(dir, "secrets"), protect: (d, _) => d, unprotect: (d, _) => d, applyAcl: false);
        var audit = new TamperEvidentAuditChain();
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store,
            auditChain: audit,
            configEncryptionKey32: key,
            requireConfigEncryption: true);

        var setupStatuses = new System.Collections.Concurrent.ConcurrentBag<int>();
        var tasks = new List<Task>();
        for (int i = 0; i < 8; i++)
        {
            int idx = i;
            tasks.Add(Task.Run(() =>
            {
                var (status, _) = api.HandleAuthRoute("POST", "/api/auth/setup",
                    JsonSerializer.Serialize(new { password = $"InitPass!{idx}", recoveryEmail = "admin@example.com" }));
                setupStatuses.Add(status);
            }, TestContext.Current.CancellationToken));
        }
        for (int i = 0; i < 8; i++)
        {
            int idx = i;
            tasks.Add(Task.Run(() =>
            {
                Assert.True(api.ApplyConfig(ValidConfigJson(50 + idx)).Ok);
            }, TestContext.Current.CancellationToken));
        }
        await Task.WhenAll(tasks);

        Assert.Equal(1, setupStatuses.Count(s => s == 200));
        Assert.Equal(7, setupStatuses.Count(s => s == 409));
        Assert.True(store.HasPassword());
        Assert.True(File.Exists(cfgPath));
        var raw = File.ReadAllBytes(cfgPath);
        Assert.True(raw.Length > 4 && raw[0] == (byte)'M' && raw[1] == (byte)'G' && raw[2] == (byte)'C' && raw[3] == (byte)'2');
        Assert.True(audit.VerifyChain().Valid);
    }

    [Fact]
    public void Med22_LoopbackConfigApi_LockContentionTimeout_ReturnsHttp503Cleanly()
    {
        var dir = Path.Combine(_tempRoot, "med22_api_503");
        var secDir = Path.Combine(dir, "secrets");
        Directory.CreateDirectory(secDir);
        var store = new DpapiMachineSecretStore(
            dir: secDir,
            protect: (d, _) => d,
            unprotect: (d, _) => d,
            applyAcl: false,
            crossProcessLockTimeout: TimeSpan.FromMilliseconds(120));
        Assert.True(store.SetupPassword("ValidPass!1", "admin@example.com").Ok);

        var normDir = Path.GetFullPath(secDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToLowerInvariant();
        var dirHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(normDir)))[..16];
        var mutexName = OperatingSystem.IsWindows() ? $"Global\\MagenLockout_{dirHash}" : $"MagenLockout_{dirHash}";

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"),
            secretStore: store);

        using var heldEvent = new ManualResetEventSlim(false);
        using var releaseEvent = new ManualResetEventSlim(false);
        var holder = new Thread(() =>
        {
            using var m = new Mutex(false, mutexName);
            m.WaitOne();
            try
            {
                heldEvent.Set();
                releaseEvent.Wait(TimeSpan.FromSeconds(5));
            }
            finally
            {
                m.ReleaseMutex();
            }
        });
        holder.Start();
        Assert.True(heldEvent.Wait(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken));
        try
        {
            var (stStatus, _) = api.HandleAuthRoute("GET", "/api/auth/status", null);
            Assert.Equal(503, stStatus);

            var (unlockStatus, _) = api.HandleAuthRoute("POST", "/api/auth/unlock", """{"password":"ValidPass!1"}""");
            Assert.Equal(503, unlockStatus);

            var (bootStatus, _, issueCookie) = api.HandleSessionTokenBootstrap("""{"password":"ValidPass!1"}""");
            Assert.Equal(503, bootStatus);
            Assert.False(issueCookie);
        }
        finally
        {
            releaseEvent.Set();
            holder.Join(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public void Med24_EvaluateReadOnlyDryRun_SchemelessHostPort_MatchesBlacklistAndWhitelistCorrectly()
    {
        var dir = Path.Combine(_tempRoot, "med24_hostport");
        Directory.CreateDirectory(dir);
        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(dir, "tok"));

        Assert.True(api.ApplyConfig(ValidConfigJson(65, wl: new[] { "bank.com" }, bl: new[] { "badsite.com" })).Ok);

        using var bl1 = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"badsite.com:443"}"""));
        Assert.Equal("Block (Personal Blacklist)", bl1.RootElement.GetProperty("verdict").GetString());

        using var bl2 = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"sub.badsite.com:8443/path"}"""));
        Assert.Equal("Block (Personal Blacklist)", bl2.RootElement.GetProperty("verdict").GetString());

        using var wl = JsonDocument.Parse(api.EvaluateReadOnlyDryRun("""{"url":"bank.com:8080/login"}"""));
        Assert.Equal("Allow (Personal Whitelist)", wl.RootElement.GetProperty("verdict").GetString());
    }

    [Fact]
    public async Task Med21_ExecuteAsync_PersistSessionTokenFailure_CleansUpListenerAndListeningFlag()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var dir = Path.Combine(_tempRoot, "med21_token_fail");
        Directory.CreateDirectory(dir);
        var badTokenPathAsDir = Path.Combine(dir, "token_is_dir");
        Directory.CreateDirectory(badTokenPathAsDir);

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = Path.Combine(dir, "cfg.json") }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: badTokenPathAsDir,
            bindMaxAttempts: 1,
            bindBaseDelayMs: 10);

        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (!api.IsListening && DateTime.UtcNow < deadline)
            await Task.Delay(15, TestContext.Current.CancellationToken);
        Assert.True(api.IsListening);

        cts.Cancel();
        await api.StopAsync(CancellationToken.None);
        Assert.False(api.IsListening);

        var verifyFree = new TcpListener(IPAddress.Loopback, port);
        try
        {
            verifyFree.Start();
        }
        finally
        {
            verifyFree.Stop();
        }
    }
}
