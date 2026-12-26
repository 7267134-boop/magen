namespace Magen.Tests.Wave03;

using System.Security.Cryptography;
using System.Text;
using Magen.Interception;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 03 — Agent D (SCR-20261221-03):
/// Comprehensive verification of PersistentSignedProcessTrustLedger, TrustClassifier, and artifacts/trust-policy.json:
/// - CRIT-20: Mandatory SHA-256 certificate thumbprint pinning, elimination of predictable MachineName+path HMAC key,
///            strict Enum &amp; invariant validation on deserialization, fail-closed tamper/corruption rejection
/// - HIGH-31: 43+ dual-use LOLBins &amp; WebView2 (msedgewebview2.exe) denied TrustedSystem bypass + hardened
///            artifacts/trust-policy.json (zero broad System32/SysWOW64/Microsoft Windows bypasses; explicit WU/Defender allowlist)
/// </summary>
public sealed class Wave03_AgentD_TrustLedgerAndLolbinsTests
{
    private sealed class StubReputationProvider : IProcessReputationProvider
    {
        private readonly Dictionary<uint, (string Path, string? Publisher, bool Signed)> _map = new();

        public void Add(uint pid, string path, string? publisher, bool signed)
            => _map[pid] = (path, publisher, signed);

        public string? GetImagePath(uint pid) => _map.TryGetValue(pid, out var v) ? v.Path : null;
        public string? GetSignerPublisher(string imagePath)
            => _map.Values.FirstOrDefault(v => string.Equals(v.Path, imagePath, StringComparison.OrdinalIgnoreCase)).Publisher;
        public bool? IsSignatureValid(string imagePath)
            => _map.Values.FirstOrDefault(v => string.Equals(v.Path, imagePath, StringComparison.OrdinalIgnoreCase)).Signed;
    }

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w03_d_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "artifacts", "trust-policy.json")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing artifacts/trust-policy.json.");
    }

    // ── CRIT-20: Mandatory SHA-256 Thumbprint Pinning in PersistentSignedProcessTrustLedger ──

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public void Crit20_Ledger_RejectsEmptyThumbprintOnRecordAndLookup(string badThumbprint)
    {
        string dir = CreateTempDir();
        try
        {
            string path = Path.Combine(dir, "ledger.mgdb");
            byte[] key = RandomNumberGenerator.GetBytes(32);
            using var ledger = new PersistentSignedProcessTrustLedger(path, hmacKey: key);

            var validId = new ProcessTrustIdentity(@"c:\windows\servicing\tiworker.exe", 4096, 123456L, "ABCDEF0123456789", 0xCAFEUL);
            var badId = validId with { CertSha256Thumbprint = badThumbprint };
            var dec = TrustDecision.TrustedSystem("os-wu-tiworker", validId.NormalizedPath);

            // Record with empty thumbprint MUST be ignored
            ledger.Record(in badId, dec);
            Assert.Equal(0, ledger.Count);

            // Record with valid thumbprint succeeds, but lookup with empty thumbprint MUST fail-closed!
            ledger.Record(in validId, dec);
            Assert.Equal(1, ledger.Count);
            Assert.False(ledger.TryLookup(in badId, out _));
            // Original valid entry must still match when real thumbprint is supplied
            Assert.True(ledger.TryLookup(in validId, out var found));
            Assert.Equal(TrafficTrust.TrustedSystem, found.Trust);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void Crit20_Ledger_MismatchedThumbprint_EvictsAndReturnsFalse()
    {
        string dir = CreateTempDir();
        try
        {
            string path = Path.Combine(dir, "ledger.mgdb");
            byte[] key = RandomNumberGenerator.GetBytes(32);
            using var ledger = new PersistentSignedProcessTrustLedger(path, hmacKey: key);

            var idA = new ProcessTrustIdentity(@"c:\windows\servicing\tiworker.exe", 4096, 123456L, "AAAABBBBCCCCDDDD", 0x1234UL);
            var idB = idA with { CertSha256Thumbprint = "9999888877776666" };

            ledger.Record(in idA, TrustDecision.TrustedSystem("os-wu-tiworker", idA.NormalizedPath));
            Assert.False(ledger.TryLookup(in idB, out _));
            Assert.Equal(0, ledger.Count); // stale/mismatched entry evicted!
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void Crit20_LoadOrCreateMachineKey_NeverUsesPredictableMachineNameHashFallback()
    {
        // Point to an unwritable/impossible path (file-as-directory collision) to force catch branch.
        string dir = CreateTempDir();
        try
        {
            string blockingFile = Path.Combine(dir, "not-a-dir");
            File.WriteAllText(blockingFile, "block");
            string impossibleLedger = Path.Combine(blockingFile, "sub", "process-ledger.mgdb");

            byte[] key1 = PersistentSignedProcessTrustLedger.LoadOrCreateMachineKey(impossibleLedger);
            byte[] key2 = PersistentSignedProcessTrustLedger.LoadOrCreateMachineKey(impossibleLedger);

            string legacySeed = $"Magen-2.4-ProcessLedger|{Environment.MachineName}|{Path.GetFullPath(impossibleLedger).ToLowerInvariant()}";
            byte[] predictableLegacyKey = SHA256.HashData(Encoding.UTF8.GetBytes(legacySeed));

            Assert.Equal(32, key1.Length);
            Assert.Equal(32, key2.Length);
            Assert.NotEqual(predictableLegacyKey, key1);
            Assert.NotEqual(predictableLegacyKey, key2);
            Assert.NotEqual(key1, key2); // Ephemeral CSPRNG keys are distinct!
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Theory]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.BypassDeepInspection, "AABBCCDD", @"c:\a.exe", true)]
    [InlineData((byte)TrafficTrust.UntrustedWeb, (byte)TrustAction.BypassDeepInspection, "AABBCCDD", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.InspectFull, "AABBCCDD", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.PolicyBlocked, (byte)TrustAction.Block, "AABBCCDD", @"c:\a.exe", false)]
    [InlineData((byte)255, (byte)TrustAction.BypassDeepInspection, "AABBCCDD", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)255, "AABBCCDD", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.BypassDeepInspection, "", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.BypassDeepInspection, "   ", @"c:\a.exe", false)]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.BypassDeepInspection, "AABBCCDD", "", false)]
    public void Crit20_IsValidPersistedRecord_EnforcesStrictEnumAndThumbprintInvariants(
        byte rawTrust, byte rawAction, string cert, string path, bool expected)
    {
        Assert.Equal(expected, PersistentSignedProcessTrustLedger.IsValidPersistedRecord(rawTrust, rawAction, cert, path));
    }

    [Theory]
    [InlineData((byte)99, (byte)TrustAction.BypassDeepInspection, "VALIDCERT")]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)99, "VALIDCERT")]
    [InlineData((byte)TrafficTrust.UntrustedWeb, (byte)TrustAction.InspectFull, "VALIDCERT")]
    [InlineData((byte)TrafficTrust.TrustedSystem, (byte)TrustAction.BypassDeepInspection, "")]
    public void Crit20_LoadFromDiskFailClosed_RejectsForgedEnumOrEmptyCertEvenWithValidHmac(
        byte forgedTrust, byte forgedAction, string forgedCert)
    {
        string dir = CreateTempDir();
        try
        {
            string ledgerPath = Path.Combine(dir, "forged.mgdb");
            byte[] hmacKey = RandomNumberGenerator.GetBytes(32);

            using var ms = new MemoryStream();
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
            {
                bw.Write(Constants.ProcessLedgerHeaderMagic);
                bw.Write(Constants.ProcessLedgerFormatVersion);
                bw.Write(1); // count
                bw.Write(@"c:\windows\servicing\tiworker.exe");
                bw.Write(4096L);
                bw.Write(123456L);
                bw.Write(forgedCert);
                bw.Write(0x1234UL);
                bw.Write(forgedTrust);
                bw.Write(forgedAction);
                bw.Write("forged-rule");
                bw.Write(@"c:\windows\servicing\tiworker.exe");
                bw.Write(DateTime.UtcNow.AddDays(7).Ticks);
            }

            byte[] payload = ms.ToArray();
            byte[] tag = HMACSHA256.HashData(hmacKey, payload);
            using (var fs = File.Create(ledgerPath))
            {
                fs.Write(payload);
                fs.Write(tag);
            }

            using var reloaded = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: hmacKey);
            Assert.Equal(0, reloaded.Count);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void Crit20_TrustClassifier_PinsRealThumbprintNotPublisherNameInLedger()
    {
        string dir = CreateTempDir();
        try
        {
            string binPath = Path.Combine(dir, "tiworker.exe");
            File.WriteAllBytes(binPath, new byte[256]);
            string ledgerPath = Path.Combine(dir, "ledger.mgdb");
            byte[] hmacKey = RandomNumberGenerator.GetBytes(32);

            var rep = new StubReputationProvider();
            rep.Add(100, binPath, "Microsoft Windows", signed: true);

            var policy = new TrustPolicyDocument(new List<TrustRule>
            {
                new TrustRule("os-wu-tiworker", TrustRuleMatchType.FileNameExact, "tiworker.exe", TrafficTrust.TrustedSystem, RequireSignature: true)
            }, true);

            string currentThumbprint = "SHA256_REAL_CERT_THUMBPRINT_0001";
            using var ledger = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: hmacKey);
            var classifier = new TrustClassifier(
                rep, policy,
                getProcessStartTimeUtcTicks: _ => null, // disable RAM cache to exercise ledger directly
                processLedger: ledger,
                getCertSha256Thumbprint: _ => currentThumbprint);

            long now = DateTime.UtcNow.Ticks;
            var d1 = classifier.Classify(100, now);
            Assert.Equal(TrafficTrust.TrustedSystem, d1.Trust);
            Assert.Equal(1, ledger.Count);

            // Verify lookup with real thumbprint succeeds first, then lookup with publisher name fails & evicts (anti-tamper)!
            Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, currentThumbprint, out var realId));
            Assert.True(ledger.TryLookup(in realId, out _));

            Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, "Microsoft Windows", out var pubId));
            Assert.False(ledger.TryLookup(in pubId, out _));
            Assert.Equal(0, ledger.Count);

            // If binary's cert thumbprint changes (attacker re-signs with another cert), ledger lookup MUST miss!
            currentThumbprint = "SHA256_ATTACKER_CERT_9999";
            Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, currentThumbprint, out var attackerId));
            Assert.False(ledger.TryLookup(in attackerId, out _));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    // ── HIGH-31: 40+ LOLBins & WebView2 Denied Bypass + Hardened trust-policy.json ──

    [Theory]
    [InlineData("curl.exe")]
    [InlineData("powershell.exe")]
    [InlineData("pwsh.exe")]
    [InlineData("certutil.exe")]
    [InlineData("certreq.exe")]
    [InlineData("bitsadmin.exe")]
    [InlineData("mshta.exe")]
    [InlineData("rundll32.exe")]
    [InlineData("regsvr32.exe")]
    [InlineData("winget.exe")]
    [InlineData("wsl.exe")]
    [InlineData("wslhost.exe")]
    [InlineData("hh.exe")]
    [InlineData("msedgewebview2.exe")]
    [InlineData("wscript.exe")]
    [InlineData("cscript.exe")]
    [InlineData("msiexec.exe")]
    [InlineData("msbuild.exe")]
    [InlineData("tar.exe")]
    [InlineData("python.exe")]
    [InlineData("python3.exe")]
    [InlineData("pythonw.exe")]
    [InlineData("node.exe")]
    [InlineData("cmd.exe")]
    [InlineData("ftp.exe")]
    [InlineData("ssh.exe")]
    [InlineData("scp.exe")]
    [InlineData("sftp.exe")]
    [InlineData("finger.exe")]
    [InlineData("esentutl.exe")]
    [InlineData("expand.exe")]
    [InlineData("extrac32.exe")]
    [InlineData("makecab.exe")]
    [InlineData("replace.exe")]
    [InlineData("findstr.exe")]
    [InlineData("desktopimgdownldr.exe")]
    [InlineData("installutil.exe")]
    [InlineData("regasm.exe")]
    [InlineData("regsvcs.exe")]
    [InlineData("cmstp.exe")]
    [InlineData("odbcconf.exe")]
    [InlineData("forfiles.exe")]
    [InlineData("pcalua.exe")]
    public void High31_LolBinsAndWebView2_MustNeverBypassMitmEvenWhenSignedByMicrosoft(string exeName)
    {
        var policyPath = Path.Combine(FindRepoRoot(), "artifacts", "trust-policy.json");
        var policy = TrustPolicyLoader.Load(policyPath);

        string fullPath = $@"C:\Windows\System32\{exeName}";
        var rep = new StubReputationProvider();
        rep.Add(500, fullPath, "Microsoft Windows", signed: true);

        var classifier = new TrustClassifier(rep, policy, getProcessStartTimeUtcTicks: _ => null);
        var decision = classifier.Classify(500, DateTime.UtcNow.Ticks);

        Assert.True(TrustClassifier.IsDualUseLolBin(fullPath));
        Assert.NotEqual(TrafficTrust.TrustedSystem, decision.Trust);
        Assert.NotEqual(TrustAction.BypassDeepInspection, decision.Action);
        Assert.Equal(TrustAction.InspectFull, decision.Action);
    }

    [Fact]
    public void High31_TrustPolicyJson_RemovesBroadSystem32SysWow64AndPublisherBypassRules()
    {
        var policyPath = Path.Combine(FindRepoRoot(), "artifacts", "trust-policy.json");
        var policy = TrustPolicyLoader.Load(policyPath);

        Assert.True(policy.TrustEnabled);

        // Broad blanket bypass rules MUST be absent!
        Assert.DoesNotContain(policy.Rules, r =>
            r.MatchType == TrustRuleMatchType.PathPrefix &&
            r.Pattern.Equals(@"c:\windows\system32\", StringComparison.OrdinalIgnoreCase) &&
            r.GrantedTrust == TrafficTrust.TrustedSystem);

        Assert.DoesNotContain(policy.Rules, r =>
            r.MatchType == TrustRuleMatchType.PathPrefix &&
            r.Pattern.Equals(@"c:\windows\syswow64\", StringComparison.OrdinalIgnoreCase) &&
            r.GrantedTrust == TrafficTrust.TrustedSystem);

        Assert.DoesNotContain(policy.Rules, r =>
            r.MatchType == TrustRuleMatchType.PublisherExact &&
            r.Pattern.Equals("Microsoft Windows", StringComparison.OrdinalIgnoreCase) &&
            r.GrantedTrust == TrafficTrust.TrustedSystem);

        // Every TrustedSystem rule MUST require Authenticode signature
        Assert.All(policy.Rules.Where(r => r.GrantedTrust == TrafficTrust.TrustedSystem),
            r => Assert.True(r.RequireSignature));
    }

    [Theory]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2409\MsMpEng.exe", true, TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection)]
    [InlineData(@"C:\Windows\servicing\TrustedInstaller.exe", true, TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection)]
    [InlineData(@"C:\Windows\System32\UsoClient.exe", true, TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection)]
    [InlineData(@"C:\Windows\System32\MoUsoCoreWorker.exe", true, TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection)]
    [InlineData(@"C:\Windows\System32\TiWorker.exe", true, TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection)]
    // Unsigned Defender/WU binary MUST fail-closed to InspectFull!
    [InlineData(@"C:\Windows\System32\UsoClient.exe", false, TrafficTrust.Unknown, TrustAction.InspectFull)]
    // Random Microsoft-signed binary in System32 NOT on explicit allowlist MUST inspect!
    [InlineData(@"C:\Windows\System32\notepad.exe", true, TrafficTrust.Unknown, TrustAction.InspectFull)]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe", true, TrafficTrust.UntrustedWeb, TrustAction.InspectFull)]
    public void High31_ExplicitAllowlist_AllowsSignedDefenderAndWindowsUpdateOnly(
        string imagePath, bool signed, TrafficTrust expectedTrust, TrustAction expectedAction)
    {
        var policyPath = Path.Combine(FindRepoRoot(), "artifacts", "trust-policy.json");
        var policy = TrustPolicyLoader.Load(policyPath);

        var rep = new StubReputationProvider();
        rep.Add(700, imagePath, "Microsoft Windows", signed);

        var classifier = new TrustClassifier(rep, policy, getProcessStartTimeUtcTicks: _ => null);
        var decision = classifier.Classify(700, DateTime.UtcNow.Ticks);

        Assert.Equal(expectedTrust, decision.Trust);
        Assert.Equal(expectedAction, decision.Action);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\CURL.EXE")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe")]
    [InlineData(@"C:\Windows\SysWOW64\certutil.exe")]
    [InlineData(@"C:\Windows\System32\BITSADMIN.EXE")]
    [InlineData(@"C:\Windows\System32\mshta.exe")]
    [InlineData(@"C:\Windows\System32\rundll32.exe")]
    [InlineData(@"C:\Windows\System32\regsvr32.exe")]
    [InlineData(@"C:\Windows\System32\msiexec.exe")]
    [InlineData(@"C:\Windows\System32\wscript.exe")]
    [InlineData(@"C:\Windows\System32\cscript.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    [InlineData(@"C:\Windows\System32\tar.exe")]
    [InlineData(@"C:\Windows\System32\ssh.exe")]
    [InlineData(@"C:\Windows\System32\scp.exe")]
    [InlineData(@"C:\Windows\System32\sftp.exe")]
    [InlineData(@"C:\Windows\System32\ftp.exe")]
    [InlineData(@"C:\Windows\System32\hh.exe")]
    [InlineData(@"C:\Windows\System32\esentutl.exe")]
    [InlineData(@"C:\Windows\System32\expand.exe")]
    [InlineData(@"C:\Windows\System32\extrac32.exe")]
    [InlineData(@"C:\Windows\System32\makecab.exe")]
    [InlineData(@"C:\Windows\System32\robocopy.exe")]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0\msedgewebview2.exe")]
    [InlineData(@"C:\Program Files\PowerShell\7\pwsh.exe")]
    [InlineData(@"C:\Users\Dev\AppData\Local\Programs\Python\Python312\python.exe")]
    public void High31_LolbinsAndWebView2_FullPathsAndMixedCase_AlwaysInspectNotBypass(string fullPath)
    {
        var policyPath = Path.Combine(FindRepoRoot(), "artifacts", "trust-policy.json");
        var policy = TrustPolicyLoader.Load(policyPath);
        var rep = new StubReputationProvider();
        rep.Add(810, fullPath, "Microsoft Windows", signed: true);
        var classifier = new TrustClassifier(rep, policy, getProcessStartTimeUtcTicks: _ => null);
        var d = classifier.Classify(810, DateTime.UtcNow.Ticks);
        Assert.NotEqual(TrustAction.BypassDeepInspection, d.Action);
    }

    [Fact]
    public void Crit20_Ledger_FileMutationAfterRecording_EvictsStaleEntryFailClosed()
    {
        string dir = Path.Combine(Path.GetTempPath(), "magen_w03_mut_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string binPath = Path.Combine(dir, "wuauclt.exe");
            File.WriteAllBytes(binPath, new byte[128]);
            string ledgerPath = Path.Combine(dir, "ledger.mgdb");
            byte[] key = RandomNumberGenerator.GetBytes(32);

            using var ledger = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key);
            Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, "THUMB_AABBCC", out var id1));
            ledger.Record(in id1, new TrustDecision(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, "os-wu"));
            Assert.True(ledger.TryLookup(in id1, out _));

            // Mutate binary size on disk (simulates binary replacement)
            File.WriteAllBytes(binPath, new byte[512]);
            Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, "THUMB_AABBCC", out var id2));
            Assert.False(ledger.TryLookup(in id2, out _));
            Assert.Equal(0, ledger.Count);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
