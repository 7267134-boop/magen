namespace Magen.Tests.Wave12;

using System.Security.Cryptography;
using System.Text;
using CsCheck;
using Magen.Core;
using Xunit;

/// <summary>
/// Wave 12 (SCR-20261223-12) — Track D:
/// MED-22 (Named OS Mutex cross-process lockout sync, corruption/deletion tamper escalation without
///         downgrading 1h -> 5s or resetting to 0, 60-second NTP clock-skew tolerance),
/// MED-23 (Recovery email '|' & control-char rejection, RSA-2048 OAEP-SHA256 190-byte overflow guard).
/// </summary>
public sealed class Wave12_AgentD_UninstallLockoutAndOaepTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"magen_w12d_{Guid.NewGuid():N}");

    public Wave12_AgentD_UninstallLockoutAndOaepTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private static DpapiMachineSecretStore CreateStore(string dir, Func<DateTimeOffset>? clock = null)
        => new(
            dir,
            protect: (b, _) => (byte[])b.Clone(),
            unprotect: (b, _) => (byte[])b.Clone(),
            applyAcl: false,
            clock: clock);

    // ── MED-22: Corruption & Deletion never reset or downgrade lockout ──

    [Fact]
    public void Med22_CorruptingLockoutFile_PreservesOrEscalatesOneHourLockout_NeverDowngradesTo5s()
    {
        var dir = Path.Combine(_tempRoot, "med22_corrupt_1h");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        // Drive failures up to maximum 3600s (1-hour) backoff
        for (int i = 0; i < 14; i++)
        {
            store.RecordFailedAttempt();
        }
        Assert.True(store.IsLockedOut(out var beforeRem));
        Assert.True(beforeRem >= TimeSpan.FromMinutes(59), $"Expected ~1h lockout, got {beforeRem}");

        // Tamper: overwrite uninstall.lockout.bin with garbage
        File.WriteAllBytes(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName), new byte[] { 0xDE, 0xAD, 0xBE, 0xEF });

        // Fresh store instance reading tampered file must preserve/escalate 1h lockout (NEVER downgrade to 5s!)
        var freshStore = CreateStore(dir, () => now);
        Assert.True(freshStore.IsLockedOut(out var afterRem));
        Assert.True(afterRem >= TimeSpan.FromMinutes(59), $"Lockout was downgraded after corruption! Got {afterRem}");
        Assert.False(freshStore.VerifyPassword("CorrectPassword!1"));
    }

    [Fact]
    public void Med22_DeletingLockoutFile_DoesNotResetLockoutToZero_AcrossSameAndFreshInstances()
    {
        var dir = Path.Combine(_tempRoot, "med22_delete");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        for (int i = 0; i < 6; i++)
            store.RecordFailedAttempt();

        Assert.True(store.IsLockedOut(out var beforeRem));
        Assert.True(beforeRem >= TimeSpan.FromSeconds(35));

        // Attacker deletes uninstall.lockout.bin
        File.Delete(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName));
        Assert.False(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName)));

        // Fresh process/instance must recover from shadow .bak and escalate (never reset to 0!)
        var freshStore = CreateStore(dir, () => now);
        Assert.True(freshStore.IsLockedOut(out var afterRem));
        Assert.True(afterRem >= beforeRem, $"Expected lockout >= {beforeRem} after deletion, got {afterRem}");
        Assert.True(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName)));
    }

    [Fact]
    public void Med22_DeletingLockoutFile_InMemoryFallbackAlsoBlocksResetWhenShadowCorrupted()
    {
        var dir = Path.Combine(_tempRoot, "med22_del_both");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        for (int i = 0; i < 5; i++)
            store.RecordFailedAttempt();

        File.Delete(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName));
        File.WriteAllBytes(Path.Combine(dir, DpapiMachineSecretStore.LockoutShadowFileName), new byte[] { 0x01, 0x02 });

        Assert.True(store.IsLockedOut(out var rem));
        Assert.True(rem >= TimeSpan.FromSeconds(20));
    }

    // ── MED-22: 60-second NTP clock-skew tolerance ──

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(15)]
    [InlineData(30)]
    [InlineData(59)]
    [InlineData(60)]
    public void Med22_NtpClockSkewWithin60Seconds_DoesNotTriggerFalseTamperLockout(int skewSeconds)
    {
        var dir = Path.Combine(_tempRoot, $"med22_ntp_ok_{skewSeconds}");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        // Simulate benign NTP backward adjustment of skewSeconds (<= 60s)
        now = now.AddSeconds(-skewSeconds);
        Assert.False(store.IsLockedOut(out _));
        Assert.True(store.VerifyPassword("CorrectPassword!1"));
    }

    [Theory]
    [InlineData(61)]
    [InlineData(120)]
    [InlineData(3600)]
    public void Med22_ClockRollbackBeyond60Seconds_TriggersFailClosedTamperLockout(int rollbackSeconds)
    {
        var dir = Path.Combine(_tempRoot, $"med22_ntp_bad_{rollbackSeconds}");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        // Roll clock back > 60s
        now = now.AddSeconds(-rollbackSeconds);
        Assert.True(store.IsLockedOut(out var rem));
        Assert.True(rem > TimeSpan.Zero);
        Assert.False(store.VerifyPassword("CorrectPassword!1"));
    }

    [Fact]
    public async Task Med22_ConcurrentCrossInstanceFailedAttempts_SerializedViaNamedOsMutex()
    {
        var dir = Path.Combine(_tempRoot, "med22_mutex_race");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var initStore = CreateStore(dir, () => now);
        initStore.SavePassword("CorrectPassword!1");

        // 8 distinct DpapiMachineSecretStore instances sharing the same directory (simulating cross-process CLI + Service)
        var stores = Enumerable.Range(0, 8).Select(_ => CreateStore(dir, () => now)).ToArray();
        using var gate = new ManualResetEventSlim(false);
        var tasks = stores.Select(s => Task.Run(() =>
        {
            gate.Wait();
            s.RecordFailedAttempt();
        })).ToArray();

        gate.Set();
        await Task.WhenAll(tasks);

        // After 8 serialized failures (3 free + 5 backoff steps: 5*2^5 = 160s), lockout must be >= 150s with zero lost updates
        var checkStore = CreateStore(dir, () => now);
        Assert.True(checkStore.IsLockedOut(out var rem));
        Assert.True(rem >= TimeSpan.FromSeconds(150), $"Expected >=150s after 8 serialized failures, got {rem}");
    }

    // ── MED-23: Recovery email '|' injection & RSA-2048 OAEP-SHA256 > 190B overflow guard ──

    [Theory]
    [InlineData("a|b@example.com", false)]
    [InlineData("admin@ex|ample.com", false)]
    [InlineData("admin@example.com|extra", false)]
    [InlineData("admin\r@example.com", false)]
    [InlineData("admin\n@example.com", false)]
    [InlineData("admin\0@example.com", false)]
    [InlineData("admin name@example.com", false)]
    [InlineData("no-at-sign.com", false)]
    [InlineData("no-dot@localhost", false)]
    [InlineData("", false)]
    [InlineData("valid.trustee+1@example.org", true)]
    [InlineData("yair@magen-filter.co.il", true)]
    public void Med23_IsValidRecoveryEmail_EnforcesDelimiterControlAndStructure(string email, bool expectedValid)
    {
        bool ok = DpapiMachineSecretStore.IsValidRecoveryEmail(email, out var err);
        Assert.Equal(expectedValid, ok);
        if (!expectedValid) Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public void Med23_SetupPasswordAndSaveRecoveryEmail_RejectOversizedEmailOver128Bytes()
    {
        var dir = Path.Combine(_tempRoot, "med23_long_email");
        var store = CreateStore(dir);
        string oversized = new string('a', 120) + "@example.com"; // 132 bytes > 128B
        Assert.True(Encoding.UTF8.GetByteCount(oversized) > DpapiMachineSecretStore.MaxRecoveryEmailUtf8Bytes);

        var (ok, err, _) = store.SetupPassword("StrongPass!1", oversized);
        Assert.False(ok);
        Assert.Contains("maximum length", err!, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ArgumentException>(() => store.SaveRecoveryEmail(oversized));
    }

    [Fact]
    public void Med23_IssueChallengeV2_RejectsPipeAndOversizedPayloadsWithArgumentException_NeverCryptographicException()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());

        // Pipe in email -> ArgumentException
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("evil|inject@example.org", "PC-01"));
        // Pipe in deviceId -> ArgumentException
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("good@example.org", "PC|INJECT"));
        // Oversized email (>128B) -> ArgumentException (NOT CryptographicException!)
        string hugeEmail = new string('x', 180) + "@example.org";
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2(hugeEmail, "PC-01"));
        // Oversized deviceId (>64B) -> ArgumentException
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("good@example.org", new string('D', 80)));

        // Near-limit valid email (120B) + 20B deviceId -> succeeds and decrypts cleanly to exact 5 pipe-separated fields!
        string longValidEmail = new string('a', 100) + "@example.org";
        string challenge = verifier.IssueChallengeV2(longValidEmail, "DESKTOP-TEST-01");
        Assert.StartsWith("MAGEN-R2.", challenge, StringComparison.Ordinal);

        string b64 = challenge["MAGEN-R2.".Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        string plain = Encoding.UTF8.GetString(rsa.Decrypt(Convert.FromBase64String(b64), RSAEncryptionPadding.OaepSHA256));
        string[] fields = plain.Split('|');
        Assert.Equal(5, fields.Length);
        Assert.Equal("MAGEN-R2", fields[0]);
        Assert.Equal("DESKTOP-TEST-01", fields[2]);
        Assert.Equal(longValidEmail, fields[3]);
    }

    [Fact]
    public void Med23_CsCheck_ArbitraryPipeInjectedEmailsAreAlwaysRejected()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());

        Gen.String[Gen.Char.AlphaNumeric, 1, 20].Select(Gen.String[Gen.Char.AlphaNumeric, 1, 15]).Sample((a, b) =>
        {
            string bad = $"{a}|{b}@example.org";
            Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(bad, out _));
            Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2(bad, "PC-01"));
        }, iter: 80, seed: "ABCDEF012345", threads: 1);
    }

    // ── Extended MED-22 & MED-23: Control-char email matrix, OAEP exact length boundary, & lockout escalation ──

    [Theory]
    [InlineData(0x01)][InlineData(0x02)][InlineData(0x07)][InlineData(0x08)]
    [InlineData(0x09)][InlineData(0x0A)][InlineData(0x0B)][InlineData(0x0C)]
    [InlineData(0x0D)][InlineData(0x1B)][InlineData(0x1F)][InlineData(0x7F)]
    public void Med23_IsValidRecoveryEmail_RejectsEveryControlByte(byte ctl)
    {
        string bad = $"user{(char)ctl}@example.org";
        Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(bad, out _));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(10)]
    [InlineData(30)]
    [InlineData(45)]
    [InlineData(55)]
    [InlineData(60)]
    public void Med22_NtpSkewWithinTolerance_PreservesActiveLockoutWithoutFalseTamperReset(int skewSeconds)
    {
        var dir = Path.Combine(_tempRoot, $"med22_skew_active_{skewSeconds}");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");

        // 3 failures -> 5s lockout
        for (int i = 0; i < 3; i++) store.RecordFailedAttempt();
        Assert.True(store.IsLockedOut(out _));

        // Advance 3s into the 5s lockout (still 2s remaining), then skew backward within <=60s tolerance:
        // must NOT trigger 5s-tamper-reset or escalate; must preserve original lockout expiry!
        now = now.AddSeconds(3);
        Assert.True(store.IsLockedOut(out var remBefore));
        Assert.Equal(2, (int)Math.Round(remBefore.TotalSeconds));

        now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero).AddSeconds(-skewSeconds);
        Assert.True(store.IsLockedOut(out var remAfterSkew));
        // Original LockoutUntilUtc was 12:00:05; at 12:00:00 - skewSeconds, remaining is 5 + skewSeconds (not escalated)
        Assert.True(remAfterSkew.TotalSeconds <= 5 + skewSeconds + 1);

        // Fresh 0-failure store skewed backward by <= 60s must remain unlocked (no false tamper lockout)
        var dir2 = Path.Combine(_tempRoot, $"med22_skew_clean_{skewSeconds}");
        var t = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var s2 = CreateStore(dir2, () => t);
        s2.SavePassword("CorrectPassword!1");
        t = t.AddSeconds(-skewSeconds);
        Assert.False(s2.IsLockedOut(out _));
    }

    [Theory]
    [InlineData(3, 5)]
    [InlineData(4, 10)]
    [InlineData(5, 20)]
    [InlineData(6, 40)]
    [InlineData(7, 80)]
    [InlineData(8, 160)]
    [InlineData(9, 320)]
    [InlineData(10, 640)]
    [InlineData(11, 1280)]
    [InlineData(12, 2560)]
    [InlineData(13, 3600)]
    public void Med22_CorruptionAtEveryBackoffTier_NeverDowngradesRemainingLockout(int failures, int expectedMinSeconds)
    {
        var dir = Path.Combine(_tempRoot, $"med22_tier_{failures}");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");
        for (int i = 0; i < failures; i++)
            store.RecordFailedAttempt();

        File.WriteAllBytes(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName), new byte[] { 0xFF, 0x00, 0xAA });
        var fresh = CreateStore(dir, () => now);
        Assert.True(fresh.IsLockedOut(out var rem));
        Assert.True(rem >= TimeSpan.FromSeconds(expectedMinSeconds), $"Tier {failures}: expected >= {expectedMinSeconds}s, got {rem}");
    }

    [Theory]
    [InlineData(10)]
    [InlineData(40)]
    [InlineData(80)]
    [InlineData(110)]
    [InlineData(116)]
    public void Med23_IssueChallengeV2_ValidEmailsUpToLimitEncryptAndDecryptCleanly(int localLen)
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        string email = new string('a', localLen) + "@example.org"; // max 116+12=128 bytes
        string challenge = verifier.IssueChallengeV2(email, "HOST-1");
        Assert.StartsWith("MAGEN-R2.", challenge, StringComparison.Ordinal);

        string b64 = challenge["MAGEN-R2.".Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        string plain = Encoding.UTF8.GetString(rsa.Decrypt(Convert.FromBase64String(b64), RSAEncryptionPadding.OaepSHA256));
        Assert.Contains($"|{email}|", plain);
    }

    [Theory]
    [InlineData("PC-01", true)]
    [InlineData("WORKSTATION_2026", true)]
    [InlineData("magen.host.local", true)]
    [InlineData("PC|01", false)]
    [InlineData("PC\n01", false)]
    [InlineData("PC\r01", false)]
    [InlineData("PC\001", false)]
    [InlineData("PC\u007F01", false)]
    public void Med23_IssueChallengeV2_DeviceIdValidationMatrix(string deviceId, bool shouldSucceed)
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        if (shouldSucceed)
        {
            var c = verifier.IssueChallengeV2("trustee@example.org", deviceId);
            Assert.StartsWith("MAGEN-R2.", c, StringComparison.Ordinal);
        }
        else
        {
            Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("trustee@example.org", deviceId));
        }
    }

    [Theory]
    [InlineData(61)]
    [InlineData(62)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(180)]
    [InlineData(600)]
    [InlineData(1800)]
    [InlineData(86400)]
    public void Med22_ClockRollbackBoundaryMatrix_StrictlyEnforcedAbove60Seconds(int rollbackSec)
    {
        var dir = Path.Combine(_tempRoot, $"med22_rb_{rollbackSec}");
        var now = new DateTimeOffset(2026, 12, 23, 15, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("ValidPass!2026");

        now = now.AddSeconds(-rollbackSec);
        Assert.True(store.IsLockedOut(out var rem));
        Assert.True(rem > TimeSpan.Zero);
    }

    // ── Shabbat Council Hardening Tests (190B OAEP Guard + BiDi/C1 Rejection + Dual Corruption + Reentrant Mutex) ──

    [Fact]
    public void Med23_IssueChallengeV2_Enforces190ByteRsa2048OaepSha256Guard()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportRSAPublicKeyPem());
        var maxValidEmail = new string('a', 110) + "@example.com";
        var maxValidDevice = new string('d', 64);
        Assert.True(DpapiMachineSecretStore.IsValidRecoveryEmail(maxValidEmail, out _));

        var ex = Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2(maxValidEmail, maxValidDevice));
        Assert.Contains("RSA-OAEP-SHA256", ex.Message);
    }

    [Theory]
    [InlineData("user\u202E@example.com")]
    [InlineData("user\u200B@example.com")]
    [InlineData("user\uFEFF@example.com")]
    [InlineData("user\u0085@example.com")]
    [InlineData("user\u2066@example.com")]
    public void Med23_IsValidRecoveryEmail_RejectsBiDiZeroWidthAndC1Controls(string spoofedEmail)
    {
        Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(spoofedEmail, out var err));
        Assert.NotNull(err);
    }

    [Theory]
    [InlineData("dev\u202E01")]
    [InlineData("dev\u200B01")]
    [InlineData("dev\u008501")]
    public void Med23_IssueChallengeV2_RejectsBiDiAndC1InDeviceId(string badDeviceId)
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportRSAPublicKeyPem());
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("trustee@example.com", badDeviceId));
    }

    [Fact]
    public void Med22_BothBinAndBakCorrupted_StillEscalatesLockoutWithoutReset()
    {
        var dir = Path.Combine(_tempRoot, "med22_dual_corrupt");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        store.SavePassword("CorrectPassword!1");
        for (int i = 0; i < 6; i++) store.RecordFailedAttempt();

        File.WriteAllBytes(Path.Combine(dir, "uninstall.lockout.bin"), new byte[] { 0xDE, 0xAD, 0xBE, 0xEF });
        File.WriteAllBytes(Path.Combine(dir, "uninstall.lockout.bak"), new byte[] { 0xBA, 0xAD, 0xF0, 0x0D });

        Assert.True(store.IsLockedOut(out var rem));
        Assert.True(rem.TotalSeconds >= 40, $"Expected >=40s preserved/escalated lockout, got {rem.TotalSeconds}s");
    }

    [Fact]
    public void Med22_ReentrantCrossProcessLock_SupportsChangePasswordAndStagedUninstallAtomically()
    {
        var dir = Path.Combine(_tempRoot, "med22_reentrant");
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore(dir, () => now);
        var setup = store.SetupPassword("InitialPass!1", "trustee@example.com");
        Assert.True(setup.Ok);

        var changed = store.ChangePassword("InitialPass!1", "RotatedPass!2", "newtrustee@example.com");
        Assert.True(changed.Ok);
        Assert.True(store.VerifyPassword("RotatedPass!2"));

        Assert.True(store.TryStageUninstallAuthorization("RotatedPass!2", out var via, out var token));
        Assert.Equal("password", via);
        Assert.True(store.TryRollbackUninstallAuthorization(token));
        Assert.True(store.TryStageUninstallAuthorization("RotatedPass!2", out _, out var token2));
        Assert.True(store.TryCommitUninstallAuthorization(token2));
    }

    [Fact]
    public void Med22_WithCrossProcessLock_MutexContentionTimeoutFailsClosed_AndRecoversAbandonedMutex()
    {
        var dir = Path.Combine(_tempRoot, "med22_mutex_contention");
        Directory.CreateDirectory(dir);
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        var store = new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => d,
            unprotect: (d, _) => d,
            applyAcl: false,
            clock: () => now,
            crossProcessLockTimeout: TimeSpan.FromMilliseconds(120));
        Assert.True(store.SetupPassword("StrongPass!1", "trustee@example.com").Ok);

        var normDir = Path.GetFullPath(dir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToLowerInvariant();
        var dirHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normDir)))[..16];
        var mutexName = OperatingSystem.IsWindows() ? $"Global\\MagenLockout_{dirHash}" : $"MagenLockout_{dirHash}";

        // 1. Contention timeout must fail closed with TimeoutException
        using var held = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        var holder = new Thread(() =>
        {
            using var m = new Mutex(false, mutexName);
            m.WaitOne();
            try { held.Set(); release.Wait(TimeSpan.FromSeconds(5)); }
            finally { m.ReleaseMutex(); }
        });
        holder.Start();
        Assert.True(held.Wait(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken));
        try
        {
            Assert.Throws<TimeoutException>(() => store.RecordFailedAttempt());
        }
        finally
        {
            release.Set();
            holder.Join(TimeSpan.FromSeconds(2));
        }

        // 2. AbandonedMutexException recovery when another thread exits without releasing the OS mutex
        var abandoner = new Thread(() =>
        {
            var m = new Mutex(false, mutexName);
            m.WaitOne();
            // Intentionally exit thread without ReleaseMutex to simulate crashed CLI process
        });
        abandoner.Start();
        Assert.True(abandoner.Join(TimeSpan.FromSeconds(2)));

        // Store must recover cleanly and continue tracking lockout state (5 attempts triggers lockout)
        for (int i = 0; i < 5; i++)
            store.RecordFailedAttempt();
        Assert.True(store.IsLockedOut(out var rem));
        Assert.True(rem.TotalSeconds > 0);
    }

    [Fact]
    public void Med23_IsValidRecoveryEmail_And_IssueChallengeV2_RejectAstralPlaneFormatRunesAndMalformedEmails()
    {
        // Astral-plane Unicode Tag character U+E0001 (Format category, surrogate pair in UTF-16)
        string tagChar = char.ConvertFromUtf32(0xE0001);
        Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail($"user{tagChar}@example.com", out _));

        // Malformed email shapes
        string[] malformed =
        {
            "a@b.c@d.com",
            "@example.com",
            "user@",
            "user@.example.com",
            "user@example.com.",
            "user@example..com",
            "user@nodot"
        };
        foreach (var bad in malformed)
            Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(bad, out _), $"Expected rejection for '{bad}'");

        // IssueChallengeV2 rejects astral-plane format rune in deviceId
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportRSAPublicKeyPem());
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("valid@example.com", $"dev{tagChar}"));
    }

    [Fact]
    public void Med22_ColdStartDualLockoutDeletion_WithExistingCredentials_EscalatesInsteadOfResettingToZero()
    {
        var dir = Path.Combine(_tempRoot, "med22_coldstart_dual_delete");
        Directory.CreateDirectory(dir);
        var now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

        var store1 = new DpapiMachineSecretStore(dir: dir, protect: (d, _) => d, unprotect: (d, _) => d, applyAcl: false, clock: () => now);
        store1.SavePassword("CorrectPass!123");
        Assert.True(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName)));
        Assert.True(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutShadowFileName)));

        // Attacker deletes BOTH uninstall.lockout.bin and uninstall.lockout.bak before a fresh process starts
        File.Delete(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName));
        File.Delete(Path.Combine(dir, DpapiMachineSecretStore.LockoutShadowFileName));

        // Fresh process instance (_lastKnownLockout == null) must detect credential presence and escalate immediately
        var store2 = new DpapiMachineSecretStore(dir: dir, protect: (d, _) => d, unprotect: (d, _) => d, applyAcl: false, clock: () => now);
        Assert.False(store2.VerifyPassword("CorrectPass!123")); // locked out by tamper escalation
        Assert.True(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutFileName)));
        Assert.True(File.Exists(Path.Combine(dir, DpapiMachineSecretStore.LockoutShadowFileName)));
    }

    [Fact]
    public void Med23_IsValidRecoveryEmail_And_IssueChallengeV2_RejectUnpairedUtf16Surrogates()
    {
        string loneHigh = "user\uD800@example.com";
        string loneLow = "user\uDC00@example.com";
        Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(loneHigh, out _));
        Assert.False(DpapiMachineSecretStore.IsValidRecoveryEmail(loneLow, out _));

        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportRSAPublicKeyPem());
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("valid@example.com", "dev\uD800id"));
        Assert.Throws<ArgumentException>(() => verifier.IssueChallengeV2("valid@example.com", "dev\uDC00id"));
    }
}
