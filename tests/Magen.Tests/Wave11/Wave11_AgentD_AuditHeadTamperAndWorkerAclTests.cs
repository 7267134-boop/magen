namespace Magen.Tests.Wave11;

using System.Security.Cryptography;
using System.Text;
using CsCheck;
using Magen.Core;
using Xunit;

/// <summary>
/// Wave 11 — Agent D (SCR-20261222-11):
/// Deep forensic disk-persistence, ACL startup lockdown, and property-based verification for:
/// MED-16 (Worker locks %ProgramData%\Magen\config &amp; dynamic-filtering.json to SYSTEM-only on service startup),
/// MED-18 (TamperEvidentAuditChain latches _diskCorrupted on .head corruption/mismatch/deletion or entry tamper so
///         subsequent Append() calls NEVER overwrite on-disk forensic evidence).
/// </summary>
public sealed class Wave11_AgentD_AuditHeadTamperAndWorkerAclTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave11_AgentD_AuditHeadTamperAndWorkerAclTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen_wave11_d_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Could not locate repo root.");
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-18: TamperEvidentAuditChain .head Corruption & Forensic Preservation
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(30)]
    [InlineData(65)]
    [InlineData(70)]
    [InlineData(100)]
    [InlineData(120)]
    public void Med18_CorruptingHeadFileAtAnyOffset_LatchesDiskCorruptedAndAppendPreservesEvidence(int offset)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, $"audit_off_{offset}.jsonl");
        var headPath = logPath + ".head";

        var writer = new TamperEvidentAuditChain(key, logPath);
        writer.Append("auth", "setup", "initial");
        writer.Append("policy", "intensity", "75");
        writer.Append("security", "lock", "hardened");

        var originalHead = File.ReadAllBytes(headPath);
        int targetOffset = offset % originalHead.Length;
        var tamperedHead = (byte[])originalHead.Clone();
        tamperedHead[targetOffset] = tamperedHead[targetOffset] == (byte)'a' ? (byte)'b' : (byte)'a';
        File.WriteAllBytes(headPath, tamperedHead);

        var reloaded = new TamperEvidentAuditChain(key, logPath);
        Assert.True(reloaded.IsDiskCorrupted);
        Assert.False(reloaded.VerifyChain().Valid);

        // Critical MED-18 invariant: subsequent Append() MUST NOT overwrite tampered .head on disk!
        reloaded.Append("auth", "post-tamper-1", "must-not-clobber");
        reloaded.Append("auth", "post-tamper-2", "must-not-clobber");

        Assert.Equal(tamperedHead, File.ReadAllBytes(headPath));

        // Fresh reload after those Appends MUST still detect the original tampering!
        var forensicReload = new TamperEvidentAuditChain(key, logPath);
        Assert.True(forensicReload.IsDiskCorrupted);
        Assert.False(forensicReload.VerifyChain().Valid);
    }

    [Fact]
    public void Med18_HeadToTailMismatch_LatchesDiskCorruptedAndAppendDoesNotEraseEvidence()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "audit_mismatch.jsonl");
        var headPath = logPath + ".head";

        var writer = new TamperEvidentAuditChain(key, logPath);
        writer.Append("auth", "e1", "first");
        writer.Append("auth", "e2", "second");
        writer.Append("auth", "e3", "third");

        // Attacker truncates the last line of main log while leaving .head intact (valid HMAC, mismatched seq/tail!)
        var lines = File.ReadAllLines(logPath);
        Assert.Equal(3, lines.Length);
        File.WriteAllLines(logPath, lines.Take(2), new UTF8Encoding(false));
        var headBefore = File.ReadAllText(headPath, Encoding.UTF8);

        var reloaded = new TamperEvidentAuditChain(key, logPath);
        Assert.True(reloaded.IsDiskCorrupted, "Head-to-tail mismatch MUST latch _diskCorrupted = true (MED-18).");
        var (valid, _, reason) = reloaded.VerifyChain();
        Assert.False(valid);
        Assert.Contains("mismatch", reason ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Subsequent Append() MUST NOT overwrite .head with a new valid seq=3 anchor!
        reloaded.Append("policy", "after-truncation", "new-event");
        Assert.Equal(headBefore, File.ReadAllText(headPath, Encoding.UTF8));

        var afterReload = new TamperEvidentAuditChain(key, logPath);
        Assert.True(afterReload.IsDiskCorrupted);
        Assert.False(afterReload.VerifyChain().Valid);
    }

    [Fact]
    public void Med18_DeletingHeadFileWhileMainLogExists_LatchesDiskCorruptedAndPreventsReminting()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "audit_missing_head.jsonl");
        var headPath = logPath + ".head";

        var writer = new TamperEvidentAuditChain(key, logPath);
        writer.Append("auth", "e1", "first");
        writer.Append("auth", "e2", "second");
        Assert.True(File.Exists(headPath));

        File.Delete(headPath);

        var reloaded = new TamperEvidentAuditChain(key, logPath);
        Assert.True(reloaded.IsDiskCorrupted);
        Assert.False(reloaded.VerifyChain().Valid);

        // Next Append() MUST NOT silently create a brand-new .head file!
        reloaded.Append("auth", "e3", "should-not-remint-head");
        Assert.False(File.Exists(headPath));
    }

    [Fact]
    public void Med18_TamperingMainLogEntryDetail_LatchesDiskCorruptedAndPreservesTamperedLog()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "audit_entry_tamper.jsonl");

        var writer = new TamperEvidentAuditChain(key, logPath);
        writer.Append("policy", "set", "intensity=80");
        writer.Append("policy", "set", "intensity=90");

        var tamperedLog = File.ReadAllText(logPath, Encoding.UTF8).Replace("intensity=80", "intensity=10", StringComparison.Ordinal);
        File.WriteAllText(logPath, tamperedLog, new UTF8Encoding(false));

        var reloaded = new TamperEvidentAuditChain(key, logPath);
        Assert.True(reloaded.IsDiskCorrupted);
        Assert.False(reloaded.VerifyChain().Valid);

        reloaded.Append("auth", "login", "admin");
        Assert.Equal(tamperedLog, File.ReadAllText(logPath, Encoding.UTF8));
    }

    [Fact]
    public void Med18_HealthyChainRoundTripAnd500EntryWrap_RemainsValidAndClean()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var logPath = Path.Combine(_tempRoot, "audit_healthy.jsonl");

        var chain = new TamperEvidentAuditChain(key, logPath);
        for (int i = 0; i < 520; i++)
            chain.Append("test", $"act-{i}", $"detail-{i}");

        Assert.False(chain.IsDiskCorrupted);
        var (v1, c1, r1) = chain.VerifyChain();
        Assert.True(v1, r1);
        Assert.Equal(500, c1);

        var reloaded = new TamperEvidentAuditChain(key, logPath);
        Assert.False(reloaded.IsDiskCorrupted);
        var (v2, c2, r2) = reloaded.VerifyChain();
        Assert.True(v2, r2);
        Assert.Equal(500, c2);
    }

    [Fact]
    public void Med18_CsCheck_RandomHeadBitFlipsAlwaysLatchDiskCorrupted_SeededDeterministic()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Gen.Int[0, 1000].Select(Gen.Int[1, 255])
            .Sample((rawOff, xorMask) =>
            {
                var logPath = Path.Combine(_tempRoot, $"cs_{Guid.NewGuid():N}.jsonl");
                var headPath = logPath + ".head";
                var c = new TamperEvidentAuditChain(key, logPath);
                c.Append("sec", "evt", "payload");
                var orig = File.ReadAllBytes(headPath);
                var mod = (byte[])orig.Clone();
                int idx = rawOff % mod.Length;
                // Avoid modifying trailing newline/whitespace that Trim() strips
                while (idx > 0 && (mod[idx] == '\r' || mod[idx] == '\n' || mod[idx] == ' '))
                    idx--;
                mod[idx] = (byte)(mod[idx] ^ xorMask);
                if (mod[idx] == '\r' || mod[idx] == '\n' || mod[idx] == ' ')
                    mod[idx] = (byte)(orig[idx] == 'z' ? 'y' : 'z');
                File.WriteAllBytes(headPath, mod);

                var reloaded = new TamperEvidentAuditChain(key, logPath);
                Assert.True(reloaded.IsDiskCorrupted);
                Assert.False(reloaded.VerifyChain().Valid);
                reloaded.Append("sec", "after", "no-clobber");
                Assert.Equal(mod, File.ReadAllBytes(headPath));
            }, iter: 40, seed: "Wave11-Med18-HeadFlip", threads: 1);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-16: Worker Locks %ProgramData%\Magen\config & dynamic-filtering.json on Startup
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med16_LockdownServiceDirectoriesOnStartup_LocksSecretsConfigAndConfigFileInServiceMode()
    {
        var root = Path.Combine(_tempRoot, "pd_full");
        var secretsDir = Path.Combine(root, "Magen", "secrets");
        var configDir = Path.Combine(root, "Magen", "config");
        var configFile = Path.Combine(configDir, "dynamic-filtering.json");
        Directory.CreateDirectory(secretsDir);
        Directory.CreateDirectory(configDir);
        File.WriteAllText(configFile, "{}");

        var calls = new List<string>();
        var locked = Worker.LockdownServiceDirectoriesOnStartup(
            programDataRoot: root,
            isUserInteractive: false,
            lockSecretsDir: p => calls.Add("secrets:" + p),
            lockConfigDir: p => calls.Add("config:" + p),
            lockConfigFile: p => calls.Add("file:" + p));

        Assert.Equal(3, locked.Count);
        Assert.Equal(new[] { "secrets:" + secretsDir, "config:" + configDir, "file:" + configFile }, calls);
    }

    [Fact]
    public void Med16_LockdownServiceDirectoriesOnStartup_SkipsWhenUserInteractive()
    {
        var root = Path.Combine(_tempRoot, "pd_interactive");
        Directory.CreateDirectory(Path.Combine(root, "Magen", "secrets"));
        Directory.CreateDirectory(Path.Combine(root, "Magen", "config"));
        File.WriteAllText(Path.Combine(root, "Magen", "config", "dynamic-filtering.json"), "{}");

        int invoked = 0;
        var locked = Worker.LockdownServiceDirectoriesOnStartup(
            programDataRoot: root,
            isUserInteractive: true,
            lockSecretsDir: _ => invoked++,
            lockConfigDir: _ => invoked++,
            lockConfigFile: _ => invoked++);

        Assert.Empty(locked);
        Assert.Equal(0, invoked);
    }

    [Theory]
    [InlineData(true, false, false, 1)]
    [InlineData(false, true, false, 1)]
    [InlineData(false, true, true, 2)]
    [InlineData(true, true, false, 2)]
    [InlineData(true, true, true, 3)]
    [InlineData(false, false, false, 0)]
    public void Med16_LockdownServiceDirectoriesOnStartup_HandlesPartialDirectoryExistence(
        bool hasSecrets, bool hasConfig, bool hasConfigFile, int expectedCount)
    {
        var root = Path.Combine(_tempRoot, $"pd_{hasSecrets}_{hasConfig}_{hasConfigFile}");
        if (hasSecrets) Directory.CreateDirectory(Path.Combine(root, "Magen", "secrets"));
        if (hasConfig) Directory.CreateDirectory(Path.Combine(root, "Magen", "config"));
        if (hasConfig && hasConfigFile)
            File.WriteAllText(Path.Combine(root, "Magen", "config", "dynamic-filtering.json"), "{}");

        var locked = Worker.LockdownServiceDirectoriesOnStartup(
            programDataRoot: root,
            isUserInteractive: false,
            lockSecretsDir: _ => { },
            lockConfigDir: _ => { },
            lockConfigFile: _ => { });

        Assert.Equal(expectedCount, locked.Count);
    }

    [Fact]
    public void Med16_SourceContract_WorkerExecuteAsyncLocksConfigBeforeStartingListeners()
    {
        var root = FindRepoRoot();
        var workerSrc = File.ReadAllText(Path.Combine(root, "src", "Magen.Core", "Worker.cs"));

        int lockIdx = workerSrc.IndexOf("LockdownServiceDirectoriesOnStartup(", StringComparison.Ordinal);
        int ipcIdx = workerSrc.IndexOf("await _ipc.StartAsync(ct)", StringComparison.Ordinal);
        Assert.True(lockIdx > 0 && lockIdx < ipcIdx,
            "Worker.ExecuteAsync must lock %ProgramData%\\Magen\\config in Phase 1 before starting IPC/listeners.");
        Assert.Contains("EnsureSystemOnlyDirectory(configDir, allowAdminDuringInstaller: false)", workerSrc, StringComparison.Ordinal);
        Assert.Contains("EnsureSystemOnlyFile(configFile)", workerSrc, StringComparison.Ordinal);
    }
}
