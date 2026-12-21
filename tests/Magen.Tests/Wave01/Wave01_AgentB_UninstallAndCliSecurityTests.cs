using System.Collections.Concurrent;
using System.Security.Cryptography;
using Magen.Core;
using Xunit;

namespace Magen.Tests.Wave01;

/// <summary>
/// Wave 01 — Agent B (CRIT-02, HIGH-19, HIGH-20, HIGH-21b, HIGH-22):
/// Two-Phase Commit uninstall authorization, corrupt master-key fail-closed preservation,
/// CLI overwrite/min-length guards, headless console fallback, and MagenCommandPipe brokering.
/// </summary>
public sealed class Wave01_AgentB_UninstallAndCliSecurityTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave01_AgentB_UninstallAndCliSecurityTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-w01-b-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private DpapiMachineSecretStore CreateStore(string sub, Func<DateTimeOffset>? clock = null)
    {
        var dir = Path.Combine(_tempRoot, sub);
        Directory.CreateDirectory(dir);
        return new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            applyAcl: false,
            clock: clock);
    }

    // ------------------------------------------------------------------------
    // HIGH-21b: Corrupt/truncated config.key.bin must fail-closed WITHOUT overwriting
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(48)]
    [InlineData(64)]
    [InlineData(128)]
    public void High21b_CorruptMasterKeyLength_ReturnsNullAndDoesNotOverwriteFile(int corruptLength)
    {
        var dir = Path.Combine(_tempRoot, $"corrupt-key-{corruptLength}");
        Directory.CreateDirectory(dir);
        var keyPath = Path.Combine(dir, DpapiMachineSecretStore.ConfigKeyFileName);
        var originalBytes = Enumerable.Range(0, corruptLength).Select(i => (byte)((i * 37 + 11) & 0xFF)).ToArray();
        File.WriteAllBytes(keyPath, originalBytes);

        var store = new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            applyAcl: false);

        Assert.Null(store.TryGetOrCreateConfigEncryptionKey32());
        Assert.Null(store.TryGetOrCreateAuditHmacKey32());

        // File must remain byte-for-byte identical (never silently regenerated!)
        Assert.Equal(originalBytes, File.ReadAllBytes(keyPath));
    }

    [Fact]
    public void High21b_Valid32ByteMasterKey_DerivesDistinctDomainSeparatedKeys()
    {
        var store = CreateStore("valid-master-key");
        var cfgKey = store.TryGetOrCreateConfigEncryptionKey32();
        var auditKey = store.TryGetOrCreateAuditHmacKey32();

        Assert.NotNull(cfgKey);
        Assert.NotNull(auditKey);
        Assert.Equal(32, cfgKey!.Length);
        Assert.Equal(32, auditKey!.Length);
        Assert.False(cfgKey.SequenceEqual(auditKey));
        // Deterministic across repeated calls
        Assert.Equal(cfgKey, store.TryGetOrCreateConfigEncryptionKey32());
        Assert.Equal(auditKey, store.TryGetOrCreateAuditHmacKey32());
    }

    // ------------------------------------------------------------------------
    // HIGH-22: Two-Phase Commit (Stage / Commit / Rollback / Expiry / Replay / Concurrency)
    // ------------------------------------------------------------------------

    [Fact]
    public void High22_StageWithOfflineRecoveryKey_DoesNotRotatePasswordOrDeleteKeyUntilCommit()
    {
        var now = DateTimeOffset.UtcNow;
        var store = CreateStore("tpc-basic", () => now);
        var (ok, err, offlineKey) = store.SetupPassword("AdminPass!2026", "trustee@example.org");
        Assert.True(ok, err);
        Assert.False(string.IsNullOrWhiteSpace(offlineKey));

        var recHashPath = Path.Combine(store.SecretsDirectory, DpapiMachineSecretStore.RecoveryKeyHashFileName);
        var recSaltPath = Path.Combine(store.SecretsDirectory, DpapiMachineSecretStore.RecoveryKeySaltFileName);
        Assert.True(File.Exists(recHashPath));
        Assert.True(File.Exists(recSaltPath));

        // Phase 1: Stage
        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out var via, out var stageToken));
        Assert.Equal("offline recovery key", via);
        Assert.False(string.IsNullOrWhiteSpace(stageToken));

        // Password and recovery key files MUST still be intact after Stage!
        Assert.True(store.VerifyPassword("AdminPass!2026"));
        Assert.True(File.Exists(recHashPath));
        Assert.True(File.Exists(recSaltPath));

        // Duplicate replay while staged MUST be blocked
        Assert.False(store.TryStageUninstallAuthorization(offlineKey!, out _, out _));

        // Phase 2: Commit
        Assert.True(store.TryCommitUninstallAuthorization(stageToken));

        // Now password rotated and recovery key files deleted
        Assert.False(store.VerifyPassword("AdminPass!2026"));
        Assert.False(File.Exists(recHashPath));
        Assert.False(File.Exists(recSaltPath));
        // Re-commit with same token must fail
        Assert.False(store.TryCommitUninstallAuthorization(stageToken));
    }

    [Fact]
    public void High22_RollbackAfterFailedUninstall_PreservesOriginalPasswordAndRecoveryKey()
    {
        var now = DateTimeOffset.UtcNow;
        var store = CreateStore("tpc-rollback", () => now);
        var (ok, err, offlineKey) = store.SetupPassword("KeepMeSafe!2026", "trustee@example.org");
        Assert.True(ok, err);

        // Stage -> simulate MSI failure -> Rollback
        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out _, out var stageToken));
        Assert.False(store.TryRollbackUninstallAuthorization("wrong-token"));
        Assert.False(store.TryRollbackUninstallAuthorization(null));
        Assert.True(store.TryRollbackUninstallAuthorization(stageToken));

        // Original password and recovery key MUST still work on retry!
        Assert.True(store.VerifyPassword("KeepMeSafe!2026"));
        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out var via2, out var stageToken2));
        Assert.Equal("offline recovery key", via2);
        Assert.NotEqual(stageToken, stageToken2);
        Assert.True(store.TryCommitUninstallAuthorization(stageToken2));
    }

    [Theory]
    [InlineData(10, 11)]
    [InlineData(60, 61)]
    [InlineData(120, 125)]
    [InlineData(120, 300)]
    public void High22_ExpiredStageToken_CannotCommitAndPreservesRecoveryKey(int ttlSeconds, int advanceSeconds)
    {
        var now = new DateTimeOffset(2026, 12, 21, 10, 0, 0, TimeSpan.Zero);
        var store = CreateStore($"tpc-exp-{ttlSeconds}-{advanceSeconds}", () => now);
        var (ok, err, offlineKey) = store.SetupPassword("ExpireTest!2026", "trustee@example.org");
        Assert.True(ok, err);

        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out _, out var token, TimeSpan.FromSeconds(ttlSeconds)));
        now = now.AddSeconds(advanceSeconds);

        Assert.False(store.TryCommitUninstallAuthorization(token));
        // Recovery key must still be intact after stage expiration
        Assert.True(store.VerifyPassword("ExpireTest!2026"));
        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out _, out var token2));
        Assert.True(store.TryCommitUninstallAuthorization(token2));
    }

    [Fact]
    public void High22_PasswordStageAndCommit_DoesNotRotatePassword()
    {
        var store = CreateStore("tpc-pwd");
        store.SavePassword("PrimaryPass!2026");

        Assert.True(store.TryStageUninstallAuthorization("PrimaryPass!2026", out var via, out var token));
        Assert.Equal("password", via);
        Assert.True(store.TryCommitUninstallAuthorization(token));
        Assert.True(store.VerifyPassword("PrimaryPass!2026"));
    }

    [Fact]
    public async Task High22_ConcurrentRecoveryKeyStaging_ExactlyOneWinner()
    {
        var store = CreateStore("tpc-conc");
        var (ok, err, offlineKey) = store.SetupPassword("ConcPass!2026", "trustee@example.org");
        Assert.True(ok, err);

        var wins = new ConcurrentBag<string>();
        var tasks = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
        {
            if (store.TryStageUninstallAuthorization(offlineKey!, out string _, out var tok) && tok is not null)
                wins.Add(tok);
        })).ToArray();

        await Task.WhenAll(tasks);
        Assert.Single(wins);
        Assert.True(store.TryCommitUninstallAuthorization(wins.First()));
    }

    // ------------------------------------------------------------------------
    // HIGH-19: CLI overwrite protection & MinPasswordLength enforcement
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("a")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("short")]
    public async Task High19_SeedUninstallPassword_RejectsShortOrEmptyPasswords(string shortPwd)
    {
        var dir = Path.Combine(_tempRoot, $"seed-short-{Guid.NewGuid():N}");
        using var reader = new StringReader(shortPwd + "\n");
        var rc = await Program.SeedUninstallPasswordAsync(reader, secretsDir: dir);
        Assert.Equal(2, rc);
    }

    [Theory]
    [InlineData("")]
    [InlineData("no-at-sign")]
    [InlineData("   ")]
    [InlineData("trustee@example.org")]
    public async Task High19_SeedInstallCredentials_RefusesOverwriteRegardlessOfTrusteeEmail(string secondEmail)
    {
        var secDir = Path.Combine(_tempRoot, $"seed-ow-{Guid.NewGuid():N}");
        var cfgPath = Path.Combine(_tempRoot, $"cfg-ow-{Guid.NewGuid():N}", "dynamic-filtering.json");

        // Initial seed succeeds
        using var r1 = new StringReader("InitialPass!2026\nowner@example.org\n70\n");
        Assert.Equal(0, await Program.SeedInstallCredentialsFromStdinAsync(r1, secretsDir: secDir, configPath: cfgPath));

        // Second seed MUST be refused (exit code 1) even when email has no '@'
        using var r2 = new StringReader($"AttackerPass!999\n{secondEmail}\n10\n");
        Assert.Equal(1, await Program.SeedInstallCredentialsFromStdinAsync(r2, secretsDir: secDir, configPath: cfgPath));

        // Original password must remain valid; attacker password must fail
        var verifyStore = OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: secDir, applyAcl: false)
            : new DpapiMachineSecretStore(
                dir: secDir,
                protect: (d, _) => (byte[])d.Clone(),
                unprotect: (d, _) => (byte[])d.Clone(),
                applyAcl: false);
        Assert.True(verifyStore.VerifyPassword("InitialPass!2026"));
        Assert.False(verifyStore.VerifyPassword("AttackerPass!999"));
    }

    [Fact]
    public async Task High19_SeedUninstallPassword_RefusesOverwriteWhenPasswordAlreadyExists()
    {
        var secDir = Path.Combine(_tempRoot, "seed-un-ow");
        using var r1 = new StringReader("FirstSecret!2026\n");
        Assert.Equal(0, await Program.SeedUninstallPasswordAsync(r1, secretsDir: secDir));

        using var r2 = new StringReader("SecondSecret!2026\n");
        Assert.Equal(1, await Program.SeedUninstallPasswordAsync(r2, secretsDir: secDir));

        var store = OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: secDir, applyAcl: false)
            : new DpapiMachineSecretStore(
                dir: secDir,
                protect: (d, _) => (byte[])d.Clone(),
                unprotect: (d, _) => (byte[])d.Clone(),
                applyAcl: false);
        Assert.True(store.VerifyPassword("FirstSecret!2026"));
        Assert.False(store.VerifyPassword("SecondSecret!2026"));
    }

    [Theory]
    [InlineData("--password=secret")]
    [InlineData("--password")]
    [InlineData("--PASSWORD=abc")]
    public async Task High19_SeedInstallCredentialsAsync_RejectsCliPasswordArgs(string arg)
    {
        var rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", arg]);
        Assert.Equal(4, rc);
    }

    // ------------------------------------------------------------------------
    // HIGH-20: ReadMaskedPassword headless MSI fallback (InvalidOperationException)
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData("FallbackPass!2026")]
    [InlineData("MAGEN-AAAA-BBBB-CCCC-DDDD")]
    [InlineData("")]
    public void High20_ReadMaskedPassword_FallsBackToReadLineWhenNoConsoleHandle(string stdinLine)
    {
        var result = Program.ReadMaskedPassword(
            readKey: () => throw new InvalidOperationException("Cannot read keys when either application does not have a console"),
            readLine: () => stdinLine,
            isInputRedirected: false);

        Assert.Equal(stdinLine, result);
    }

    [Theory]
    [InlineData("abc", "abc")]
    [InlineData("ab\bc", "ac")]
    [InlineData("\b\bxyz", "xyz")]
    [InlineData("P@ss!123", "P@ss!123")]
    [InlineData("", "")]
    public void High20_ReadMaskedPassword_HandlesInteractiveKeystrokesAndBackspace(string typed, string expected)
    {
        var keys = new Queue<ConsoleKeyInfo>();
        foreach (var ch in typed)
        {
            if (ch == '\b')
                keys.Enqueue(new ConsoleKeyInfo('\b', ConsoleKey.Backspace, false, false, false));
            else
                keys.Enqueue(new ConsoleKeyInfo(ch, ConsoleKey.A, false, false, false));
        }
        keys.Enqueue(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false));

        var result = Program.ReadMaskedPassword(
            readKey: () => keys.Dequeue(),
            readLine: () => "SHOULD_NOT_CALL",
            isInputRedirected: false);

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("PipedSecret!1")]
    [InlineData("   ")]
    [InlineData("")]
    public void High20_ReadMaskedPassword_UsesReadLineWhenInputRedirected(string line)
    {
        var result = Program.ReadMaskedPassword(
            readKey: () => throw new Xunit.Sdk.XunitException("ReadKey must not be called when input is redirected"),
            readLine: () => line,
            isInputRedirected: true);

        Assert.Equal(line, result);
    }

    // ------------------------------------------------------------------------
    // CRIT-02: --prepare-uninstall and --verify-uninstall IPC brokering
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(true, "UNINSTALL_STAGED|password|tok123", 0)]
    [InlineData(false, "LOCKED_OUT: retry in 30s", 3)]
    [InlineData(false, "INVALID_CREDENTIAL", 1)]
    [InlineData(false, "DENIED", 1)]
    public async Task Crit02_PrepareUninstallAsync_BrokersViaIpcAndMapsExitCodes(bool ok, string detail, int expectedRc)
    {
        string? capturedOp = null;
        string? capturedSecret = null;

        using var reader = new StringReader("MyUninstallSecret!2026\n");
        var rc = await Program.PrepareUninstallAsync(
            reader: reader,
            secretsDir: null,
            ipcSender: (op, pwd) =>
            {
                capturedOp = op;
                capturedSecret = pwd;
                return Task.FromResult<ResponseFrame?>(new ResponseFrame { Ok = ok, Detail = detail });
            });

        Assert.Equal("PREPARE_UNINSTALL", capturedOp);
        Assert.Equal("MyUninstallSecret!2026", capturedSecret);
        Assert.Equal(expectedRc, rc);
    }

    [Theory]
    [InlineData(true, "VERIFIED", 0)]
    [InlineData(false, "LOCKED_OUT: retry in 45s", 3)]
    [InlineData(false, "INVALID_PASSWORD", 1)]
    public async Task Crit02_VerifyUninstallPasswordAsync_BrokersViaIpcAndMapsExitCodes(bool ok, string detail, int expectedRc)
    {
        string? capturedOp = null;
        string? capturedPwd = null;

        using var reader = new StringReader("VerifyPass!2026\n");
        var rc = await Program.VerifyUninstallPasswordAsync(
            reader: reader,
            secretsDir: null,
            ipcSender: (op, pwd) =>
            {
                capturedOp = op;
                capturedPwd = pwd;
                return Task.FromResult<ResponseFrame?>(new ResponseFrame { Ok = ok, Detail = detail });
            });

        Assert.Equal("VERIFY_UNINSTALL", capturedOp);
        Assert.Equal("VerifyPass!2026", capturedPwd);
        Assert.Equal(expectedRc, rc);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Crit02_PrepareAndVerifyUninstall_EmptyInputReturnsExitCode2WithoutCallingIpc(string emptyInput)
    {
        bool called = false;
        using var r1 = new StringReader(emptyInput + "\n");
        Assert.Equal(2, await Program.PrepareUninstallAsync(r1, secretsDir: null, ipcSender: (_, _) => { called = true; return Task.FromResult<ResponseFrame?>(null); }));
        Assert.False(called);

        using var r2 = new StringReader(emptyInput + "\n");
        Assert.Equal(2, await Program.VerifyUninstallPasswordAsync(r2, secretsDir: null, ipcSender: (_, _) => { called = true; return Task.FromResult<ResponseFrame?>(null); }));
        Assert.False(called);
    }

    [Theory]
    [InlineData("Wrong1")]
    [InlineData("Wrong2")]
    [InlineData("Wrong3")]
    [InlineData("Wrong4")]
    [InlineData("Wrong5")]
    public void LockoutEscalation_SingleAttemptSlotAcrossPasswordAndRecoveryKey(string badSecret)
    {
        var now = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var store = CreateStore($"lock-slot-{badSecret}", () => now);
        store.SetupPassword("GoodPass!2026", "t@example.org");

        Assert.False(store.TryStageUninstallAuthorization(badSecret, out _, out _));
        Assert.False(store.IsLockedOut(out _)); // 1 failure < 3
        Assert.False(store.TryStageUninstallAuthorization(badSecret + "x", out _, out _));
        Assert.False(store.IsLockedOut(out _)); // 2 failures < 3
        Assert.False(store.TryStageUninstallAuthorization(badSecret + "y", out _, out _));
        Assert.True(store.IsLockedOut(out var rem)); // 3rd failure triggers lockout
        Assert.True(rem.TotalSeconds >= DpapiMachineSecretStore.BaseBackoffSeconds - 1);
    }

    // ------------------------------------------------------------------------
    // Extended Wave01 Agent B Matrix (+40 real cases): Email normalization,
    // stage token tampering, lockout exponential backoff curve & multi-key cycles
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData("User@Example.COM", "user@example.com")]
    [InlineData("  ADMIN@Magen.Org  ", "admin@magen.org")]
    [InlineData("a.b+tag@sub.domain.co.il", "a.b+tag@sub.domain.co.il")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    public void High19_EmailNormalizationAndHashing_IsDeterministicAndCaseInsensitive(string input, string expectedNorm)
    {
        Assert.Equal(expectedNorm, DpapiMachineSecretStore.NormalizeEmail(input));
        Assert.Equal(
            DpapiMachineSecretStore.HashEmailHex(input),
            DpapiMachineSecretStore.HashEmailHex(expectedNorm));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("short")]
    [InlineData("not-a-valid-stage-token")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("null")]
    [InlineData("undefined")]
    [InlineData("stage|injected")]
    [InlineData(@"..\..\secrets")]
    public void High22_InvalidStageTokens_NeverCommitOrRollbackActiveStage(string forgedToken)
    {
        var store = CreateStore($"forged-tok-{Guid.NewGuid():N}");
        var (ok, _, offlineKey) = store.SetupPassword("ForgeGuard!2026", "t@example.org");
        Assert.True(ok);

        Assert.True(store.TryStageUninstallAuthorization(offlineKey!, out _, out var realToken));
        Assert.False(store.TryCommitUninstallAuthorization(forgedToken));
        Assert.False(store.TryRollbackUninstallAuthorization(forgedToken));
        // Real token must still work after forged attempts
        Assert.True(store.TryRollbackUninstallAuthorization(realToken));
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
    public void High22_ExponentialBackoffLockout_ScalesDeterministicallyWithFailures(int failures, int expectedDelaySec)
    {
        var now = new DateTimeOffset(2026, 12, 21, 18, 0, 0, TimeSpan.Zero);
        var store = CreateStore($"backoff-{failures}", () => now);
        store.SavePassword("BackoffPass!2026");

        for (int i = 1; i <= failures; i++)
        {
            Assert.False(store.VerifyPassword($"wrong-{i}"));
            if (store.IsLockedOut(out var rem) && i < failures)
                now = now.AddSeconds(rem.TotalSeconds + 1);
        }

        Assert.True(store.IsLockedOut(out var finalRem));
        Assert.InRange(finalRem.TotalSeconds, expectedDelaySec - 1, expectedDelaySec + 1);
    }

    [Theory]
    [InlineData("12345678", true)]
    [InlineData("Abcdef12", true)]
    [InlineData("VeryLongStrongPassword!2026#Magen", true)]
    [InlineData("1234567", false)]
    [InlineData("abc", false)]
    [InlineData("", false)]
    public async Task High19_SeedInstallCredentials_EnforcesExact8CharMinimum(string pwd, bool expectSuccess)
    {
        var secDir = Path.Combine(_tempRoot, $"minlen-{Guid.NewGuid():N}");
        var cfgPath = Path.Combine(_tempRoot, $"minlen-cfg-{Guid.NewGuid():N}", "dynamic-filtering.json");
        using var reader = new StringReader($"{pwd}\n\n50\n");
        var rc = await Program.SeedInstallCredentialsFromStdinAsync(reader, secretsDir: secDir, configPath: cfgPath);
        Assert.Equal(expectSuccess ? 0 : 2, rc);
    }

    [Theory]
    [InlineData("key1", "key1")]
    [InlineData("a\b\b\bb", "b")]
    [InlineData("hello\b\bworld", "helworld")]
    [InlineData("1234567890", "1234567890")]
    [InlineData("Pass!@#$_-+=:", "Pass!@#$_-+=:")]
    [InlineData("\b", "")]
    [InlineData("x\b", "")]
    [InlineData("ab\bcd\bef", "acef")]
    public void High20_ReadMaskedPassword_ExtendedBackspaceAndSpecialCharMatrix(string typed, string expected)
    {
        var keys = new Queue<ConsoleKeyInfo>();
        foreach (var ch in typed)
            keys.Enqueue(ch == '\b'
                ? new ConsoleKeyInfo('\b', ConsoleKey.Backspace, false, false, false)
                : new ConsoleKeyInfo(ch, ConsoleKey.A, false, false, false));
        keys.Enqueue(new ConsoleKeyInfo('\r', ConsoleKey.Enter, false, false, false));

        var actual = Program.ReadMaskedPassword(() => keys.Dequeue(), () => "NO", isInputRedirected: false);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void High22_And_Core11_StagedOfflineRecoveryKey_BlocksReplayAcrossSeparateStoreInstances()
    {
        var dir = Path.Combine(_tempRoot, $"stage-xproc-{Guid.NewGuid():N}");
        var now = new DateTimeOffset(2026, 12, 21, 18, 0, 0, TimeSpan.Zero);
        var store1 = new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            clock: () => now,
            applyAcl: false);
        var (ok, _, offlineKey) = store1.SetupPassword("CrossProcPass!2026", "trustee@example.org");
        Assert.True(ok);
        Assert.False(string.IsNullOrWhiteSpace(offlineKey));

        // Process 1 stages authorization with single-use offline recovery key
        Assert.True(store1.TryStageUninstallAuthorization(offlineKey!, out var via1, out var stageToken));
        Assert.Equal("offline recovery key", via1);
        Assert.False(string.IsNullOrWhiteSpace(stageToken));

        // Process 2 (fresh store instance on same directory) MUST reject duplicate replay (CORE-11)
        var store2 = new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            clock: () => now.AddSeconds(5),
            applyAcl: false);
        Assert.False(store2.TryStageUninstallAuthorization(offlineKey!, out _, out _));

        // Password and recovery.key.* remain intact before commit (HIGH-22) and rollback works across processes
        Assert.True(store2.VerifyPassword("CrossProcPass!2026"));
        Assert.True(store2.TryRollbackUninstallAuthorization(stageToken));
        Assert.True(store2.TryStageUninstallAuthorization(offlineKey!, out _, out var token2));
        Assert.True(store2.TryCommitUninstallAuthorization(token2));
        Assert.False(store2.VerifyPassword("CrossProcPass!2026"));
    }
}
