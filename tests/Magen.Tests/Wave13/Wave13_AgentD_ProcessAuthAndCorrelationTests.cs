using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests.Wave13;

/// <summary>
/// Wave 13 — Agent D (SCR-20261225-13):
/// MED-37: Anti-Timestomping SHA-256 + length cache key, single SafeFileHandle, bounded LRU eviction.
/// MED-38: SysWOW64/servicing/WinSxS trust paths + strict Microsoft Root CA &amp; EKU validation (blocks CN spoofing).
/// MED-39: ProcessCorrelationTable value-checked EnsureCapacity + UDP wildcard (0 / ::) cleanup on CLOSE.
/// </summary>
public sealed class Wave13_AgentD_ProcessAuthAndCorrelationTests : IDisposable
{
    private readonly string _tempDir;

    public Wave13_AgentD_ProcessAuthAndCorrelationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen-w13d-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ── MED-37: Anti-Timestomping SHA-256 cache key + bounded eviction ──

    [Fact]
    public void Med37_VerifyCacheKey_DefeatsTimestompingWithIdenticalMtimeAndLength()
    {
        ProcessAuthenticator.ClearVerifyCacheForTesting();
        string file = Path.Combine(_tempDir, "binary.bin");
        var fixedTime = new DateTime(2025, 01, 01, 12, 0, 0, DateTimeKind.Utc);
        File.WriteAllBytes(file, [0x4D, 0x5A, 0x01, 0x02, 0x03, 0x04]);
        File.SetLastWriteTimeUtc(file, fixedTime);

        int calls = 0;
        var res1 = ProcessAuthenticator.VerifyAndExtractForTesting(file, (_, _) => { calls++; return (true, "ValidCo"); });
        Assert.True(res1.IsValid);
        Assert.Equal(1, calls);

        // Repeat with identical content -> cache hit
        var res2 = ProcessAuthenticator.VerifyAndExtractForTesting(file, (_, _) => { calls++; return (false, null); });
        Assert.True(res2.IsValid);
        Assert.Equal(1, calls);

        // Tamper 1 byte keeping SAME length AND restoring EXACT LastWriteTimeUtc (timestomping)!
        File.WriteAllBytes(file, [0x4D, 0x5A, 0x01, 0x02, 0x03, 0xFF]);
        File.SetLastWriteTimeUtc(file, fixedTime);

        var res3 = ProcessAuthenticator.VerifyAndExtractForTesting(file, (_, _) => { calls++; return (false, null); });
        Assert.False(res3.IsValid);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void Med37_VerifyCache_BoundedEvictionNeverWipesEntireCache()
    {
        ProcessAuthenticator.ClearVerifyCacheForTesting();
        for (int i = 0; i < 40; i++)
        {
            string f = Path.Combine(_tempDir, $"sample-{i}.bin");
            File.WriteAllBytes(f, BitConverter.GetBytes(i));
            var r = ProcessAuthenticator.VerifyAndExtractForTesting(f, (_, k) => (true, k.ContentSha256Hex[..8]));
            Assert.True(r.IsValid);
        }
        Assert.True(ProcessAuthenticator.VerifyCacheCount >= 40);
    }

    [Fact]
    public void Med37_TryComputeFileVerifyKey_RewindsStreamAndProducesExactSha256()
    {
        string f = Path.Combine(_tempDir, "hashcheck.bin");
        byte[] data = "magen-wave13-integrity-check"u8.ToArray();
        File.WriteAllBytes(f, data);

        using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.Read);
        Assert.True(ProcessAuthenticator.TryComputeFileVerifyKey(fs, f, out var key));
        Assert.Equal(0, fs.Position);
        Assert.Equal(data.Length, key.FileLength);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), key.ContentSha256Hex);
        Assert.Equal(f.ToLowerInvariant(), key.NormalizedPath);
    }

    // ── MED-38: SysWOW64 / servicing / WinSxS + anti-spoofing X.509 chain validation ──

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe", true)]
    [InlineData(@"C:\Windows\System32\drivers\etc\foo.exe", true)]
    [InlineData(@"C:\Windows\SysWOW64\cmd.exe", true)]
    [InlineData(@"C:\Windows\servicing\TrustedInstaller.exe", true)]
    [InlineData(@"C:\Windows\WinSxS\amd64_foo\bar.dll", true)]
    [InlineData(@"C:\Windows\System32_evil\svchost.exe", false)]
    [InlineData(@"C:\Windows\SysWOW64_evil\app.exe", false)]
    [InlineData(@"C:\Windows\servicing_fake\x.exe", false)]
    [InlineData(@"C:\Windows\WinSxS_fake\x.dll", false)]
    [InlineData(@"C:\Windows\System32\..\Temp\evil.exe", false)]
    [InlineData(@"C:\Windows\SysWOW64\..\..\Users\evil.exe", false)]
    [InlineData(@"C:\Users\alice\Downloads\svchost.exe", false)]
    [InlineData(@"C:\Temp\msedge.exe", false)]
    [InlineData("", false)]
    public void Med38_IsTrustedWindowsSystemDirectory_HandlesSystemDirsAndBlocksSpoofing(
        string path, bool expected)
    {
        bool actual = ProcessAuthenticator.IsTrustedWindowsSystemDirectory(
            path,
            windowsDir: @"C:\Windows",
            system32Dir: @"C:\Windows\System32",
            sysWow64Dir: @"C:\Windows\SysWOW64");
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("Microsoft Windows")]
    [InlineData("Microsoft Corporation")]
    [InlineData("Microsoft Windows Publisher")]
    [InlineData("microsoft windows")]
    public void Med38_ValidatePublisherCertificate_RejectsSelfSignedSpoofedMicrosoftCn(string spoofCn)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={spoofCn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, critical: false));
        using var selfSigned = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        Assert.False(ProcessAuthenticator.ValidatePublisherCertificate(selfSigned, null, out var pub));
        Assert.Null(pub);
    }

    [Fact]
    public void Med38_ValidatePublisherCertificate_RejectsRogueCaEvenWithCodeSigningEku()
    {
        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Rogue Local Root CA", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var rogueRoot = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=Microsoft Windows", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, critical: false));
        using var leaf = leafReq.Create(rogueRoot, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3, 4]);

        var extra = new X509Certificate2Collection { rogueRoot };
        // Without trusting rogueRoot -> MUST reject!
        Assert.False(ProcessAuthenticator.ValidatePublisherCertificate(leaf, extra, out var pub));
        Assert.Null(pub);

        // When explicitly anchored (simulating genuine Microsoft root) -> MUST accept!
        string testRootSha256 = rogueRoot.GetCertHashString(HashAlgorithmName.SHA256);
        Assert.True(ProcessAuthenticator.ValidatePublisherCertificate(leaf, extra, out var trustedPub, extraTrustedRootThumbprint: testRootSha256));
        Assert.Equal("Microsoft Windows", trustedPub);
    }

    [Fact]
    public void Med38_ValidatePublisherCertificate_RejectsMicrosoftCertWithoutCodeSigningEku()
    {
        using var rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Test MS Root", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var root = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=Microsoft Windows", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        // ServerAuth EKU instead of CodeSigning / Windows System Component
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
        using var leaf = leafReq.Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(30), [5, 6, 7, 8]);

        var extra = new X509Certificate2Collection { root };
        string rootThumb = root.GetCertHashString(HashAlgorithmName.SHA256);
        Assert.False(ProcessAuthenticator.ValidatePublisherCertificate(leaf, extra, out _, extraTrustedRootThumbprint: rootThumb));
    }

    // ── MED-39: ProcessCorrelationTable value-checked eviction + UDP wildcard cleanup ──

    [Fact]
    public void Med39_EnsureCapacity_ValueCheckedRemovalPreservesReRegisteredPortEntry()
    {
        using var table = new ProcessCorrelationTable(capacity: 10, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        // Register port 40000 as PID 111 (becomes oldest queue node)
        table.RegisterFull(111, 0xC0A8010Au, 40000, FlowInfo.ProtoTcp, false, false, t0);
        // Fill 9 more distinct ports so table is at capacity=10
        for (ushort p = 40001; p <= 40009; p++)
            table.RegisterFull(500, 0xC0A8010Au, p, FlowInfo.ProtoTcp, false, false, t0 + 1);
        // Re-register port 40000 as PID 999 (queue is now [stale(40000,111), 40001..40009, fresh(40000,999)])
        table.RegisterFull(999, 0xC0A8010Au, 40000, FlowInfo.ProtoTcp, false, false, t0 + 2);
        // Trigger EnsureCapacity (targetRemove=1): stale(40000,111) MUST NOT evict fresh(40000,999); oldest live 40001 is evicted instead!
        table.RegisterFull(500, 0xC0A8010Au, 40010, FlowInfo.ProtoTcp, false, false, t0 + 3);

        Assert.True(table.TryGet(0xC0A8010Au, 40000, FlowInfo.ProtoTcp, t0 + 5, out uint pid, out _));
        Assert.Equal(999u, pid);
        Assert.False(table.TryGet(0xC0A8010Au, 40001, FlowInfo.ProtoTcp, t0 + 5, out _, out _));
    }

    [Theory]
    [InlineData((ushort)53100)]
    [InlineData((ushort)53101)]
    [InlineData((ushort)53102)]
    [InlineData((ushort)53103)]
    public void Med39_SocketClose_Ipv4Udp_CleansExactAndWildcardWithoutTouchingOtherPid(ushort port)
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        var capture = new SocketContextCapture(table, trust, NullLogger<SocketContextCapture>.Instance);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        // Wildcard bind (0.0.0.0:port) + concrete NIC entry owned by PID 700
        table.RegisterFull(700, 0u, port, FlowInfo.ProtoUdp, false, false, t0);
        table.RegisterFull(700, 0xC0A8010Au, port, FlowInfo.ProtoUdp, false, false, t0);

        // Close from DIFFERENT PID 999 must NOT wipe PID 700's wildcard entry
        var wrongPidClose = new WindivertAddress
        {
            FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketClose << 8),
            Protocol = FlowInfo.ProtoUdp,
            ProcessId = 999,
            LocalAddr0 = 0xC0A8010Au,
            LocalPort = port,
        };
        capture.HandleEvent(ref wrongPidClose);
        Assert.True(table.TryGetWithDecision(0xC0A8010Au, port, FlowInfo.ProtoUdp, t0 + 1, out uint survivingPid, out _, out _, out _));
        Assert.Equal(700u, survivingPid);

        // Close from matching PID 700 cleans BOTH concrete AND wildcard entry
        var closeAddr = wrongPidClose;
        closeAddr.ProcessId = 700;
        capture.HandleEvent(ref closeAddr);
        Assert.False(table.TryGetWithDecision(0xC0A8010Au, port, FlowInfo.ProtoUdp, t0 + 2, out _, out _, out _, out _));
        Assert.Equal(0, table.Count);
    }

    [Fact]
    public void Med39_SocketClose_Ipv6Udp_CleansExactAndWildcardEntries()
    {
        using var table = new ProcessCorrelationTable(sweepInterval: Timeout.InfiniteTimeSpan);
        var trust = new TrustClassifier(AuthenticodeProcessReputationProvider.Instance);
        var capture = new SocketContextCapture(table, trust, NullLogger<SocketContextCapture>.Instance);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        UInt128 v6 = ProcessCorrelationTable.FromWindivertIpv6(1, 0, 0, 0x20010DB8u);
        table.RegisterFullV6(800, UInt128.Zero, 54321, FlowInfo.ProtoUdp, false, false, t0);
        table.RegisterFullV6(800, v6, 54321, FlowInfo.ProtoUdp, false, false, t0);

        var closeAddr = new WindivertAddress
        {
            FlagsBitfield = WinDivertNative.LayerSocket | ((uint)WinDivertNative.EventSocketClose << 8) | (1u << 20),
            Protocol = FlowInfo.ProtoUdp,
            ProcessId = 800,
            LocalAddr0 = 1,
            LocalAddr1 = 0,
            LocalAddr2 = 0,
            LocalAddr3 = 0x20010DB8u,
            LocalPort = 54321,
        };
        capture.HandleEvent(ref closeAddr);
        Assert.False(table.TryGetV6WithDecision(v6, 54321, FlowInfo.ProtoUdp, t0 + 1, out _, out _, out _, out _));
        Assert.Equal(0, table.Count);
    }
}
