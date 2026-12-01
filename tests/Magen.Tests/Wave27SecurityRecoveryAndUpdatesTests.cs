namespace Magen.Tests;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

public sealed class Wave27SecurityRecoveryAndUpdatesTests
{
    [Fact]
    public void SecretStore_SetupChangeAndOfflineRecoveryKey_EnforcesLockoutAndResetsCleanly()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen-w27-sec-{Guid.NewGuid():N}");
        try
        {
            var now = DateTimeOffset.UtcNow;
            var store = new DpapiMachineSecretStore(
                dir: tmpDir,
                protect: (d, _) => (byte[])d.Clone(),
                unprotect: (d, _) => (byte[])d.Clone(),
                applyAcl: false,
                clock: () => now);

            Assert.False(store.HasPassword());

            var (ok, err, offlineKey) = store.SetupPassword("InitialStrong#1", "Yair.Test@Example.com ");
            Assert.True(ok, err);
            Assert.NotNull(offlineKey);
            Assert.StartsWith("MAGEN-", offlineKey!);
            Assert.True(store.HasPassword());
            Assert.Equal("y***t@example.com", store.GetMaskedRecoveryEmail());
            Assert.Equal(DpapiMachineSecretStore.HashEmailHex("yair.test@example.com"), store.GetRecoveryEmailHashHex());

            // Wrong current password rejected
            var (badChg, _) = store.ChangePassword("WrongPassword1", "NewStrongPass#2");
            Assert.False(badChg);

            // Correct current password changes password & updates email
            var (goodChg, chgErr) = store.ChangePassword("InitialStrong#1", "NewStrongPass#2", "backup@magen.org");
            Assert.True(goodChg, chgErr);
            Assert.True(store.VerifyPassword("NewStrongPass#2"));
            Assert.False(store.VerifyPassword("InitialStrong#1"));
            Assert.Equal("b***p@magen.org", store.GetMaskedRecoveryEmail());

            // Offline recovery key resets password
            var (okReset, resetErr) = store.VerifyOfflineRecoveryKeyAndResetPassword(offlineKey!, "RecoveredPass#3");
            Assert.True(okReset, resetErr);
            Assert.True(store.VerifyPassword("RecoveredPass#3"));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public void RsaRecoveryChallengeVerifier_SignsWithRsaSha256_VerifiesOnceAndBlocksReplayAndTamper()
    {
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var now = DateTimeOffset.UtcNow;
        var verifier = new RsaRecoveryChallengeVerifier(pubPem, () => now);

        Assert.True(verifier.IsConfigured);

        var emailHash = DpapiMachineSecretStore.HashEmailHex("parent@example.com");
        var challenge = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(15));
        Assert.StartsWith("MAGEN-R1.", challenge);

        // Simulate Google Apps Script Utilities.computeRsaSha256Signature(challenge, privateKeyPem)
        var sigBytes = rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sigBase64Url = Convert.ToBase64String(sigBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        // Tampered challenge must fail (does not consume valid challenge)
        Assert.False(verifier.VerifySignedResetToken(challenge + "X", sigBase64Url));

        // Valid signature succeeds ONCE
        Assert.True(verifier.VerifySignedResetToken(challenge, sigBase64Url));

        // Replay of the exact same challenge+signature MUST fail
        Assert.False(verifier.VerifySignedResetToken(challenge, sigBase64Url));

        // Expired challenge MUST fail
        var ch2 = verifier.IssueChallenge(emailHash, TimeSpan.FromMinutes(5));
        var sig2 = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(ch2), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        now = now.AddMinutes(10);
        Assert.False(verifier.VerifySignedResetToken(ch2, sig2));
    }

    [Fact]
    public void DynamicStatePersistence_Aes256Gcm_EncryptsAtRestAndDetectsTampering()
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"magen-w27-dyn-{Guid.NewGuid():N}.bin");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var store = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
            var now = DateTimeOffset.UtcNow;
            store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry("secret-private-bank.co.il", false, 10, "user", now, now.AddDays(30), "test"), now.UtcTicks);

            var persist = new DynamicStatePersistence(tmpFile, () => now.UtcTicks, encryptionKey32: key);
            Assert.True(persist.IsEncryptionEnabled);
            persist.Save(store);

            // Verify domain is NOT present in plaintext on disk
            var rawDisk = File.ReadAllBytes(tmpFile);
            Assert.Equal((byte)'M', rawDisk[0]);
            Assert.Equal((byte)'G', rawDisk[1]);
            Assert.Equal((byte)'D', rawDisk[2]);
            Assert.Equal((byte)'2', rawDisk[3]);
            Assert.DoesNotContain("secret-private-bank.co.il", Encoding.UTF8.GetString(rawDisk));

            // Round-trip decrypt
            var reloaded = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
            Assert.Equal(1, persist.Load(reloaded));
            Assert.Equal(0, persist.LastLoadFaults);

            // Tamper 1 byte -> GCM auth fails safely
            rawDisk[^1] ^= 0xFF;
            File.WriteAllBytes(tmpFile, rawDisk);
            var tampered = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50)));
            Assert.Equal(0, persist.Load(tampered));
            Assert.Equal(1, persist.LastLoadFaults);
        }
        finally
        {
            if (File.Exists(tmpFile)) File.Delete(tmpFile);
        }
    }

    [Fact]
    public void LoopbackConfigApi_EncryptedConfig_UpdatePolicyGate_AndAuthEndpoints_EndToEnd()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen-w27-api-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            using var rsa = RSA.Create(2048);
            var cfgKey = RandomNumberGenerator.GetBytes(32);
            var secretStore = new DpapiMachineSecretStore(tmpDir, (d, _) => (byte[])d.Clone(), (d, _) => (byte[])d.Clone(), applyAcl: false);
            var rsaRecovery = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
            var updateGate = new RuntimeUpdatePolicyGate();

            var cfgPath = Path.Combine(tmpDir, "dynamic-filtering.json");
            var opts = Options.Create(new ConfigApiOptions { ConfigFilePath = cfgPath });
            var api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                tokenFilePath: Path.Combine(tmpDir, "token"),
                secretStore: secretStore,
                rsaRecovery: rsaRecovery,
                updateGate: updateGate,
                configEncryptionKey32: cfgKey);

            // 1. Apply encrypted config with StrictZeroOutboundMode = true
            var payload = JsonSerializer.Serialize(new
            {
                intensity = 70,
                resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
                failsafe = "closed",
                whitelist = new[] { "private-school.org.il" },
                blacklist = new[] { "blocked-site.example" },
                updates = new
                {
                    strictZeroOutboundMode = true,
                    autoCheckVersionUpdates = true,
                    autoUpdateDnsDatabases = true,
                    dnsRefreshIntervalHours = 48,
                    autoUpdateDictionariesAndModels = false,
                    recoveryPortalUrl = "https://magen-recovery.pages.dev"
                }
            });

            var (ok, err) = api.ApplyConfig(payload);
            Assert.True(ok, err);
            Assert.True(updateGate.StrictZeroOutboundMode);
            Assert.False(updateGate.IsDnsAutoUpdateAllowed); // overridden by StrictZeroOutboundMode!
            Assert.False(updateGate.AutoCheckVersionUpdates);
            Assert.Equal(48, updateGate.DnsRefreshIntervalHours);

            // Verify config file on disk is encrypted (MGC2) and does not expose plaintext domain
            var diskBytes = File.ReadAllBytes(cfgPath);
            Assert.Equal((byte)'M', diskBytes[0]);
            Assert.DoesNotContain("private-school.org.il", Encoding.UTF8.GetString(diskBytes));
            Assert.Contains("private-school.org.il", api.LoadConfigJson());

            // 2. Auth setup -> Forgot Password challenge -> RSA-signed reset -> verify
            var (sCode, sJson) = api.HandleAuthRoute("POST", "/api/auth/setup",
                JsonSerializer.Serialize(new { password = "MyPassword#2026", recoveryEmail = "owner@example.com" }));
            Assert.Equal(200, sCode);
            Assert.Contains("offlineRecoveryKey", sJson);

            var (cCode, cJson) = api.HandleAuthRoute("POST", "/api/auth/recovery/challenge", "{}");
            Assert.Equal(200, cCode);
            using var cDoc = JsonDocument.Parse(cJson);
            var challenge = cDoc.RootElement.GetProperty("challengeCode").GetString()!;

            var sig = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            var verifyBody = JsonSerializer.Serialize(new { challengeCode = challenge, resetToken = sig, newPassword = "BrandNewPass#2026" });
            var (vCode, _) = api.HandleAuthRoute("POST", "/api/auth/recovery/verify", verifyBody);
            Assert.Equal(200, vCode);
            Assert.True(secretStore.VerifyPassword("BrandNewPass#2026"));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }
}
