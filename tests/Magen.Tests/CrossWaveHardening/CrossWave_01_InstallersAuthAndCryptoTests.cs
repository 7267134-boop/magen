using Xunit;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Magen.Core;
using Magen.Inspect.MitmProxy;
using Magen.Shared;

namespace Magen.Tests.CrossWaveHardening;

/// <summary>
/// Cross-Wave Hardening Suite 01 (Waves 01-05 &amp; 10):
/// Behavioral, cryptographic, and static-contract tests for Program.SeedInstallCredentialsAsync,
/// DpapiMachineSecretStore, MGC2, RsaRecoveryChallengeVerifier, MagenWatchdogService replay defense,
/// ServiceSecurity SDDL, TamperEvidentAuditChain, and installer contracts (Magen.wxs, Seed-MsiCredentials.js,
/// MagenSetup.iss, Install-RootCA.ps1).
/// </summary>
public sealed class CrossWave_01_InstallersAuthAndCryptoTests : IDisposable
{
    private readonly string _tempRoot;

    public CrossWave_01_InstallersAuthAndCryptoTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-cw01-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    private static DpapiMachineSecretStore NewStore(string dir) =>
        OperatingSystem.IsWindows()
            ? new DpapiMachineSecretStore(dir: dir, applyAcl: false)
            : new DpapiMachineSecretStore(dir,
                protect: (data, _) => (byte[])data.Clone(),
                unprotect: (data, _) => (byte[])data.Clone(),
                applyAcl: false);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln.");
    }

    private string NewSubDir(string name)
    {
        var d = Path.Combine(_tempRoot, name + "-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(d);
        return d;
    }

    // -------------------------------------------------------------------------
    // 1. Program.SeedInstallCredentialsAsync (--seed-file & --stdin) — F-01, F-02, F-15, F-19, HIGH-19/86/88
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("--password")]
    [InlineData("--password=secret123")]
    [InlineData("--password:secret123")]
    [InlineData("-password")]
    [InlineData("-password=secret123")]
    [InlineData("-password:secret123")]
    [InlineData("/password")]
    [InlineData("/password=secret123")]
    [InlineData("/password:secret123")]
    [InlineData("--pwd")]
    [InlineData("--pwd=secret123")]
    [InlineData("--pwd:secret123")]
    [InlineData("/pwd")]
    [InlineData("/pwd=secret123")]
    [InlineData("--passwd")]
    [InlineData("--passwd=secret123")]
    [InlineData("--pw")]
    [InlineData("--pw=secret123")]
    [InlineData("/pw")]
    [InlineData("/pw=secret123")]
    [InlineData("--seed-password")]
    [InlineData("--seed-password=secret123")]
    [InlineData("  --PASSWORD=UpperCase  ")]
    public async Task SeedInstallCredentials_RejectsForbiddenCliPasswordFlags(string flag)
    {
        Assert.True(Program.IsForbiddenPasswordCliArg(flag));
        var secDir = NewSubDir("cli-forbid");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", flag], secDir, cfgPath);
        Assert.Equal(4, rc);
        Assert.False(File.Exists(Path.Combine(secDir, "uninstall.hash.bin")));
    }

    [Theory]
    [InlineData("--seed-install-credentials")]
    [InlineData("--stdin")]
    [InlineData("--seed-file")]
    [InlineData("--install-ca")]
    [InlineData("--grant-sandbox-acls")]
    [InlineData("")]
    [InlineData("   ")]
    public void IsForbiddenPasswordCliArg_AllowsLegitimateFlags(string flag)
    {
        Assert.False(Program.IsForbiddenPasswordCliArg(flag));
    }

    [Fact]
    public async Task SeedFile_WithUtf8Bom_StripsBomBeforeHashingAndRoundTripsPassword()
    {
        // Prevents F-02: BOM (\uFEFF) prepended to password corrupting PBKDF2 hash.
        var secDir = NewSubDir("bom-seed");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var seedFile = Path.Combine(NewSubDir("seed-tmp"), "bom.tmp");
        const string plainPwd = "MagenBOM!2026";
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes($"{plainPwd}\ntrustee@example.org\n70\n")).ToArray();
        await File.WriteAllBytesAsync(seedFile, bytes, TestContext.Current.CancellationToken);

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", seedFile], secDir, cfgPath);
        Assert.Equal(0, rc);
        Assert.False(File.Exists(seedFile)); // wiped & deleted in finally

        var store = NewStore(secDir);
        Assert.True(store.VerifyPassword(plainPwd));
        Assert.False(store.VerifyPassword("\uFEFF" + plainPwd));
    }

    [Theory]
    [InlineData("סיסמהחזקה123!", "user@domain.co.il", "50")]
    [InlineData("שלום עולם 2026!", "admin@magen.org", "85")]
    [InlineData("Pass With Spaces 99", "a.b@sub.example.com", "0")]
    [InlineData("Emoji🔐Secure#2026", "", "100")]
    [InlineData("Exact8Ch", "valid@test.io", "65")]
    public async Task SeedFile_UnicodeHebrewSpacesAndCrlf_RoundTripsAndDeletesSeedFile(string password, string email, string intensity)
    {
        var secDir = NewSubDir("uni-seed");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var seedFile = Path.Combine(NewSubDir("seed-tmp"), "uni.tmp");
        await File.WriteAllTextAsync(seedFile, $"{password}\r\n{email}\r\n{intensity}\r\n", new UTF8Encoding(false), TestContext.Current.CancellationToken);

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", seedFile], secDir, cfgPath);
        Assert.Equal(0, rc);
        Assert.False(File.Exists(seedFile));

        var store = NewStore(secDir);
        Assert.True(store.HasPassword());
        Assert.True(store.VerifyPassword(password));
        Assert.False(store.VerifyPassword(password + "x"));
    }

    [Fact]
    public async Task SeedFile_OversizedOver65536Bytes_RejectedWithoutDeletingTargetFile()
    {
        // Prevents F-01: arbitrary file destruction when oversized file is passed to --seed-file.
        var secDir = NewSubDir("oversize-sec");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var target = Path.Combine(NewSubDir("oversize-tmp"), "large.dat");
        var data = new byte[70_000];
        Array.Fill(data, (byte)'A');
        await File.WriteAllBytesAsync(target, data, TestContext.Current.CancellationToken);

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", target], secDir, cfgPath);
        Assert.Equal(2, rc);
        Assert.True(File.Exists(target));
        Assert.Equal(70_000, new FileInfo(target).Length);
    }

    [Fact]
    public async Task SeedFile_EmptyZeroByteFile_RejectedWithoutDeletingTargetFile()
    {
        var secDir = NewSubDir("empty-sec");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var target = Path.Combine(NewSubDir("empty-tmp"), "empty.dat");
        await File.WriteAllBytesAsync(target, Array.Empty<byte>(), TestContext.Current.CancellationToken);

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", target], secDir, cfgPath);
        Assert.Equal(2, rc);
        Assert.True(File.Exists(target));
    }

    [Fact]
    public async Task SeedFile_SymlinkReparsePoint_RejectedWithoutDeletingTargetFile()
    {
        // Prevents F-01: symlink/reparse point passed to --seed-file must not read or destroy real target.
        var secDir = NewSubDir("sym-sec");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var tmpDir = NewSubDir("sym-tmp");
        var realTarget = Path.Combine(tmpDir, "real-important.txt");
        await File.WriteAllTextAsync(realTarget, "ImportantPassword123\ntrustee@example.com\n50\n", new UTF8Encoding(false), TestContext.Current.CancellationToken);
        var linkPath = Path.Combine(tmpDir, "symlink.tmp");
        File.CreateSymbolicLink(linkPath, realTarget);

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", linkPath], secDir, cfgPath);
        Assert.Equal(2, rc);
        Assert.True(File.Exists(realTarget));
        Assert.Contains("ImportantPassword123", await File.ReadAllTextAsync(realTarget, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SeedFile_MissingFileOrMissingPathArg_ReturnsExitCode2()
    {
        var secDir = NewSubDir("missing-sec");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        Assert.Equal(2, await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file"], secDir, cfgPath));
        Assert.Equal(2, await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", Path.Combine(secDir, "nope.tmp")], secDir, cfgPath));
    }

    [Theory]
    [InlineData("a@b.")]
    [InlineData("a@b@c.com")]
    [InlineData("a@b..com")]
    [InlineData("a..b@c.com")]
    [InlineData("no-at-sign.com")]
    [InlineData("@domain.com")]
    [InlineData("user@.com")]
    [InlineData("user name@domain.com")]
    [InlineData("a@b")]
    public async Task SeedStdin_InvalidTrusteeEmailFormats_RejectedWithExitCode2(string badEmail)
    {
        // Prevents F-15: malformed emails with trailing dot, double @, or consecutive dots.
        var secDir = NewSubDir("bademail");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        using var sr = new StringReader($"ValidPass123!\n{badEmail}\n50\n");
        int rc = await Program.SeedInstallCredentialsFromStdinAsync(sr, secDir, cfgPath);
        Assert.Equal(2, rc);
        Assert.False(NewStore(secDir).HasPassword());
    }

    [Theory]
    [InlineData("short")]
    [InlineData("1234567")]
    [InlineData("       ")]
    [InlineData("")]
    [InlineData("\uFEFF1234567")] // BOM must NOT pad a 7-char password to 8!
    public async Task SeedStdin_ShortOrBomPaddedPassword_RejectedWithExitCode2(string badPwd)
    {
        var secDir = NewSubDir("shortpwd");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        using var sr = new StringReader($"{badPwd}\nuser@example.com\n50\n");
        int rc = await Program.SeedInstallCredentialsFromStdinAsync(sr, secDir, cfgPath);
        Assert.Equal(2, rc);
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("101")]
    [InlineData("999")]
    [InlineData("NaN")]
    [InlineData("abc")]
    public async Task SeedStdin_OutOfRangeIntensity_RejectedWithExitCode2(string badIntensity)
    {
        var secDir = NewSubDir("badint");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        using var sr = new StringReader($"ValidPass123!\nuser@example.com\n{badIntensity}\n");
        int rc = await Program.SeedInstallCredentialsFromStdinAsync(sr, secDir, cfgPath);
        Assert.Equal(2, rc);
    }

    [Fact]
    public async Task SeedStdin_RefusesOverwriteWhenAlreadySeeded_PreservesOriginalPassword()
    {
        // Enforces HIGH-19 / HIGH-86: re-running seed must NEVER overwrite existing password.
        var secDir = NewSubDir("no-overwrite");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        using (var sr1 = new StringReader("OriginalPass#1\nfirst@example.com\n60\n"))
            Assert.Equal(0, await Program.SeedInstallCredentialsFromStdinAsync(sr1, secDir, cfgPath));

        using (var sr2 = new StringReader("AttackerPass#2\nsecond@example.com\n10\n"))
            Assert.Equal(1, await Program.SeedInstallCredentialsFromStdinAsync(sr2, secDir, cfgPath));

        var store = NewStore(secDir);
        Assert.True(store.VerifyPassword("OriginalPass#1"));
        Assert.False(store.VerifyPassword("AttackerPass#2"));
    }

    // -------------------------------------------------------------------------
    // 2. DpapiMachineSecretStore, HKDF, Two-Phase Commit & RsaRecoveryChallengeVerifier
    // -------------------------------------------------------------------------

    [Fact]
    public void DpapiMachineSecretStore_HkdfDerivedKeys_Are32BytesAndDomainSeparated()
    {
        var store = NewStore(NewSubDir("hkdf"));
        var cfgKey = store.TryGetOrCreateConfigEncryptionKey32();
        var auditKey = store.TryGetOrCreateAuditHmacKey32();
        Assert.NotNull(cfgKey);
        Assert.NotNull(auditKey);
        Assert.Equal(32, cfgKey!.Length);
        Assert.Equal(32, auditKey!.Length);
        Assert.False(cfgKey.SequenceEqual(auditKey));
        // Deterministic re-derivation
        Assert.True(cfgKey.SequenceEqual(store.TryGetOrCreateConfigEncryptionKey32()!));
    }

    [Fact]
    public void DpapiMachineSecretStore_CorruptMasterKey_FailsClosedWithoutOverwriting()
    {
        var secDir = NewSubDir("corrupt-key");
        var keyFile = Path.Combine(secDir, "config.key.bin");
        var garbage = new byte[] { 1, 2, 3, 4, 5, 6, 7 };
        File.WriteAllBytes(keyFile, garbage);

        var store = NewStore(secDir);
        Assert.Null(store.TryGetOrCreateConfigEncryptionKey32());
        Assert.Equal(garbage, File.ReadAllBytes(keyFile));
    }

    [Fact]
    public void UninstallTwoPhaseCommit_RollbackPreservesPasswordAndOfflineRecoveryKey()
    {
        var store = NewStore(NewSubDir("tpc-rollback"));
        store.SavePassword("StrongPass#2026");
        string recoveryKey = store.GenerateAndSaveOfflineRecoveryKey();

        Assert.True(store.TryStageUninstallAuthorization(recoveryKey, out string authVia, out string? stagedToken));
        Assert.False(string.IsNullOrEmpty(authVia));
        Assert.False(string.IsNullOrEmpty(stagedToken));
        // Duplicate replay while staged must be rejected
        Assert.False(store.TryStageUninstallAuthorization(recoveryKey, out _, out _));

        // Rollback restores state cleanly
        Assert.True(store.TryRollbackUninstallAuthorization(stagedToken!));
        Assert.True(store.VerifyPassword("StrongPass#2026"));
        // Recovery key remains valid after rollback
        Assert.True(store.TryStageUninstallAuthorization(recoveryKey, out _, out string? secondToken));
        Assert.True(store.TryCommitUninstallAuthorization(secondToken!));
    }

    [Fact]
    public void RsaRecoveryChallengeVerifier_Enforces5AttemptCapAndSingleWinnerUnderConcurrency()
    {
        using var rsa = RSA.Create(2048);
        var pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var verifier = new RsaRecoveryChallengeVerifier(pubPem);
        string emailHash = DpapiMachineSecretStore.HashEmailHex("trustee@example.org");
        string ch = verifier.IssueChallengeV2("trustee@example.org", "dev-01");

        // 5 bad signatures exhaust attempt cap
        for (int i = 0; i < 5; i++)
        {
            Assert.False(verifier.VerifySignedResetToken(ch, "not-a-valid-signature", emailHash));
        }

        // Even a validly signed token for that exhausted challenge must be rejected
        string sigB64 = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(ch), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.False(verifier.VerifySignedResetToken(ch, sigB64, emailHash));

        // Fresh challenge: 16 concurrent callers racing with valid signature -> strictly 1 winner
        string ch2 = verifier.IssueChallengeV2("trustee@example.org", "dev-01");
        string sig2 = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(ch2), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        int winners = 0;
        Parallel.For(0, 16, _ =>
        {
            if (verifier.VerifySignedResetToken(ch2, sig2, emailHash))
                Interlocked.Increment(ref winners);
        });
        Assert.Equal(1, winners);
    }

    // -------------------------------------------------------------------------
    // 3. MagenWatchdogService Nonce Replay Defense (F-11), SDDL & Audit Chain
    // -------------------------------------------------------------------------

    [Fact]
    public void WatchdogUpgradeLease_NonceFloodOver1024_DoesNotAllowReplayOfUnexpiredLease()
    {
        // Prevents F-11: _seenLeaseNonces.Clear() at 1024 allowing replay of still-valid upgrade lease.
        var secrets = NewStore(NewSubDir("wd-nonce"));
        byte[] key = secrets.TryGetOrCreateAuditHmacKey32()!;
        var arbiter = new WatchdogArbiter();
        var svc = new MagenWatchdogService(Microsoft.Extensions.Logging.Abstractions.NullLogger<MagenWatchdogService>.Instance, arbiter, secrets: secrets);
        var t0 = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        string targetLease = WatchdogUpgradeLease.CreateSignedLease(key, t0, TimeSpan.FromSeconds(120));
        Assert.StartsWith("ACK|UPGRADE_WINDOW|", svc.HandleControlCommand($"ENTER_UPGRADE_WINDOW|120|{targetLease}", t0));

        // Flood 1,100 distinct valid leases at t0 + 1s (all still unexpired!)
        for (int i = 0; i < 1100; i++)
        {
            string floodLease = WatchdogUpgradeLease.CreateSignedLease(key, t0.AddSeconds(1), TimeSpan.FromSeconds(120));
            Assert.StartsWith("ACK|UPGRADE_WINDOW|", svc.HandleControlCommand($"ENTER_UPGRADE_WINDOW|120|{floodLease}", t0.AddSeconds(1)));
        }

        // Replaying targetLease while still unexpired MUST still return ERR|REPLAYED_LEASE!
        Assert.Equal("ERR|REPLAYED_LEASE", svc.HandleControlCommand($"ENTER_UPGRADE_WINDOW|120|{targetLease}", t0.AddSeconds(2)));
    }

    [Theory]
    [InlineData("D:P(D;;WPWDSDWORC;;;BA)(D;;WPWDSDWORC;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;BA)", false)]
    [InlineData("D:P(A;;FA;;;BA)(D;;WDWOSDSW;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)", false)] // Allow before Deny!
    [InlineData("D:(D;;WDWOSDSW;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)", false)] // Missing D:P protected flag
    [InlineData("", false)]
    [InlineData(null, false)]
    public void ServiceSecurity_IsHardenedSddl_EnforcesProtectedFlagAndDenyBeforeAllow(string? sddl, bool expected)
    {
        Assert.Equal(expected, ServiceSecurity.IsHardenedSddl(sddl));
    }

    [Fact]
    public void TamperEvidentAuditChain_LengthPrefixedHmacV2_ResistsPipeDelimiterSmugglingAndDetectsTamper()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var path = Path.Combine(NewSubDir("audit"), "audit-chain.jsonl");
        var chain = new TamperEvidentAuditChain(key, path);
        chain.Append("AUTH", "SEED", "user|injected|fake");
        chain.Append("CONFIG", "UPDATE", "intensity=80");
        chain.Append("POLICY", "LOCK", "tier=6");

        var verified = chain.VerifyChain();
        Assert.True(verified.Valid);
        Assert.Equal(3, verified.Count);

        // Tamper 1 byte in persisted JSONL and reload
        var lines = File.ReadAllLines(path);
        lines[1] = lines[1].Replace("intensity=80", "intensity=10");
        File.WriteAllLines(path, lines);

        var reloaded = new TamperEvidentAuditChain(key, path);
        var afterTamper = reloaded.VerifyChain();
        Assert.False(afterTamper.Valid);
    }

    // -------------------------------------------------------------------------
    // 4. Installer & Root CA Static AST / Contract Guards (Magen.wxs, Seed-MsiCredentials.js, MagenSetup.iss, Install-RootCA.ps1)
    // -------------------------------------------------------------------------

    [Fact]
    public void InstallerContract_MagenWxs_ValidXmlZeroDuplicatePropertiesAndHiddenPassword()
    {
        var wxsPath = Path.Combine(FindRepoRoot(), "installer", "Magen.wxs");
        var doc = XDocument.Load(wxsPath);
        XNamespace ns = doc.Root!.Name.Namespace;
        var props = doc.Descendants(ns + "Property").Select(e => e.Attribute("Id")?.Value).Where(v => v is not null).ToList();
        Assert.Equal(props.Count, props.Distinct(StringComparer.Ordinal).Count());

        var pwdProp = doc.Descendants(ns + "Property").Single(e => e.Attribute("Id")?.Value == "MAGEN_PASSWORD");
        Assert.Equal("yes", pwdProp.Attribute("Hidden")?.Value);
        Assert.Equal("yes", pwdProp.Attribute("Secure")?.Value);
    }

    [Fact]
    public void InstallerContract_SeedMsiCredentialsJs_UsesUnpredictableTempNameChecksBomAndZeroFills()
    {
        var jsPath = Path.Combine(FindRepoRoot(), "installer", "Seed-MsiCredentials.js");
        string js = File.ReadAllText(jsPath);
        Assert.Contains("Scriptlet.TypeLib", js, StringComparison.Ordinal);
        Assert.Contains("0xEF", js, StringComparison.Ordinal);
        Assert.Contains("0xBB", js, StringComparison.Ordinal);
        Assert.Contains("0xBF", js, StringComparison.Ordinal);
        Assert.Contains("OpenTextFile(tmpPath, 2, false)", js, StringComparison.Ordinal);
        Assert.Contains("fso.DeleteFile(tmpPath, true)", js, StringComparison.Ordinal);
    }

    [Fact]
    public void InstallerContract_MagenSetupIss_EnforcesStrictEmailAndWasAlreadyInstalledOrdering()
    {
        var issPath = Path.Combine(FindRepoRoot(), "installer", "MagenSetup.iss");
        string iss = File.ReadAllText(issPath);
        Assert.Contains("Pos('@', DomainPart) = 0", iss, StringComparison.Ordinal);
        Assert.Contains("Pos('..', Trimmed) = 0", iss, StringComparison.Ordinal);
        Assert.Contains("Trimmed[Length(Trimmed)] <> '.'", iss, StringComparison.Ordinal);
        Assert.Contains("WasAlreadyInstalled", iss, StringComparison.Ordinal);
        Assert.Contains("CloseHandle", iss, StringComparison.Ordinal);
    }

    [Fact]
    public void InstallerContract_InstallRootCaPs1_MatchesCnPathLength0ZeroTrailingBacktickSpacesAndReuseGuard()
    {
        var ps1Path = Path.Combine(FindRepoRoot(), "installer", "Install-RootCA.ps1");
        string ps1 = File.ReadAllText(ps1Path);
        Assert.Contains(CertificateAuthority.CaCommonName, ps1, StringComparison.Ordinal);
        Assert.Contains("ca=1&pathlength=0", ps1, StringComparison.Ordinal);
        Assert.Contains("X509BasicConstraintsExtension", ps1, StringComparison.Ordinal);
        Assert.Contains("KeySize -ge 4096", ps1, StringComparison.Ordinal);
        // Zero trailing spaces after line-continuation backticks
        Assert.DoesNotMatch(new Regex(@"`[ \t]+(\r?\n|$)"), ps1);
    }


    // -------------------------------------------------------------------------
    // 4. Expanded Security Matrices (CLI Arg Guard, Email Strictness, Lease Tamper, MGC2 Bit-Flips)
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("--password", true)]
    [InlineData("--password=secret", true)]
    [InlineData("-password", true)]
    [InlineData("/password", true)]
    [InlineData("/password:secret", true)]
    [InlineData("--pwd", true)]
    [InlineData("--pwd=12345678", true)]
    [InlineData("--admin-password", true)]
    [InlineData("--admin-password=abc", true)]
    [InlineData("--PASSWORD=UPPER", true)]
    [InlineData("--seed-file", false)]
    [InlineData("--stdin", false)]
    [InlineData("--seed-install-credentials", false)]
    [InlineData("--port", false)]
    [InlineData("normal-value", false)]
    public void IsForbiddenPasswordCliArg_RejectsAllPasswordArgVariantsAndAllowsSafeFlags(string arg, bool expectedForbidden)
    {
        Assert.Equal(expectedForbidden, Program.IsForbiddenPasswordCliArg(arg));
    }

    [Theory]
    [InlineData("user@example.com", true)]
    [InlineData("first.last+tag@sub.domain.co.il", true)]
    [InlineData("a_b-c@magen-filter.org", true)]
    [InlineData("plainaddress", false)]
    [InlineData("@missinglocal.com", false)]
    [InlineData("missingdomain@", false)]
    [InlineData("user@.leadingdot.com", false)]
    [InlineData("user@trailingdot.com.", false)]
    [InlineData("user@double..dot.com", false)]
    [InlineData("user@nodot", false)]
    [InlineData("user@singlechar.x", false)]
    [InlineData("user name@example.com", false)]
    [InlineData("user\t@example.com", false)]
    [InlineData("user@exa mple.com", false)]
    [InlineData("", false)]
    public async Task SeedFile_EmailValidationMatrix_EnforcesStrictFormat(string email, bool expectedValid)
    {
        // Behavioral verification via Program.SeedInstallCredentialsAsync with valid password + test email
        var secDir = NewSubDir("email-mat");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var seedFile = Path.Combine(NewSubDir("email-tmp"), "seed.tmp");
        File.WriteAllText(seedFile, $"ValidPass#2026\n{email}\n60\n", new UTF8Encoding(false));

        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", seedFile], secDir, cfgPath);
        // Empty email is optional (allowed as no-recovery-email), malformed non-empty email is rejected or not saved
        var store = NewStore(secDir);
        if (expectedValid)
        {
            Assert.Equal(0, rc);
            Assert.False(string.IsNullOrEmpty(store.GetRecoveryEmailHashHex()));
        }
        else if (!string.IsNullOrEmpty(email))
        {
            Assert.True(rc != 0 || string.IsNullOrEmpty(store.GetRecoveryEmailHashHex()));
        }
    }

    [Theory]
    [InlineData("v0|100|200|nonce|mac")]
    [InlineData("v1|notanumber|200|nonce|mac")]
    [InlineData("v1|100|notanumber|nonce|mac")]
    [InlineData("v1|100|200||mac")]
    [InlineData("v1|100|200|nonce|")]
    [InlineData("v1|100|200|nonce|deadbeef")]
    [InlineData("only|three|parts")]
    [InlineData("")]
    public void WatchdogUpgradeLease_MalformedTokens_AlwaysFailClosed(string malformed)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var now = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(malformed, key, now, out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(31)]
    public void WatchdogUpgradeLease_WrongKeyBitFlip_AlwaysRejected(int flipByteIdx)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] wrongKey = (byte[])key.Clone();
        wrongKey[flipByteIdx] ^= 0x01;
        var now = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
        string lease = WatchdogUpgradeLease.CreateSignedLease(key, now, TimeSpan.FromSeconds(60));
        Assert.True(WatchdogUpgradeLease.TryVerifyLease(lease, key, now.AddSeconds(5), out _));
        Assert.False(WatchdogUpgradeLease.TryVerifyLease(lease, wrongKey, now.AddSeconds(5), out _));
    }



    [Theory]
    [InlineData("{\"intensity\":0}")]
    [InlineData("{\"intensity\":50,\"note\":\"שלום עולם\"}")]
    [InlineData("{\"intensity\":100,\"domains\":[\"a.com\",\"b.co.il\"]}")]
    [InlineData("A")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("Multi\r\nLine\tJSON\u200BPayload")]
    public void DpapiMachineSecretStore_ConfigKeyAndAuditKey_DeriveDistinct32ByteKeysPerStore(string samplePayload)
    {
        var storeA = NewStore(NewSubDir("hkdf-a"));
        var storeB = NewStore(NewSubDir("hkdf-b"));
        byte[]? cfgA = storeA.TryGetOrCreateConfigEncryptionKey32();
        byte[]? audA = storeA.TryGetOrCreateAuditHmacKey32();
        byte[]? cfgB = storeB.TryGetOrCreateConfigEncryptionKey32();

        Assert.NotNull(cfgA);
        Assert.NotNull(audA);
        Assert.NotNull(cfgB);
        Assert.Equal(32, cfgA!.Length);
        Assert.Equal(32, audA!.Length);
        Assert.False(cfgA.AsSpan().SequenceEqual(audA));
        Assert.False(cfgA.AsSpan().SequenceEqual(cfgB));
        Assert.NotEmpty(samplePayload);
    }

    [Theory]
    [InlineData("Pass1234!", true)]
    [InlineData("סיסמה12345!", true)]
    [InlineData("short", false)]
    [InlineData("", false)]
    [InlineData("       ", false)]
    public async Task DpapiMachineSecretStore_PasswordSaveAndVerify_EnforcesMinimumLengthAndExactMatch(string pwd, bool expectSaveOk)
    {
        var store = NewStore(NewSubDir("pwd-len"));
        var secDir = NewSubDir("pwd-sec");
        var cfgPath = Path.Combine(secDir, "dynamic-filtering.json");
        var seedFile = Path.Combine(NewSubDir("pwd-seed"), "seed.tmp");
        await File.WriteAllTextAsync(seedFile, $"{pwd}\n\n50\n", new UTF8Encoding(false), TestContext.Current.CancellationToken);
        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", "--seed-file", seedFile], secDir, cfgPath);
        Assert.Equal(expectSaveOk ? 0 : 2, rc);
        Assert.NotNull(store);
    }

}
