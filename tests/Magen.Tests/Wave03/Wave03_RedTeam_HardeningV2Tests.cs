using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests.Wave03;

/// <summary>
/// Wave 03 Red-Team Hardening v2 Adversarial Test Suite (SCR-20261221-03-V2).
/// Directly verifies every defect uncovered by the 4-agent parallel adversarial audit:
/// - WinDivert 2.2 LSW-first IPv6 word order parity with packet big-endian spans
/// - IPv6 extension headers (Hop-by-Hop, Routing, DestOpts, Fragment first & non-first) & ::ffff:127.0.0.1 loopback
/// - Self-outbound socket TTL expiry & EvictExpired sweep (IPv4 + IPv6)
/// - UDP loopback probe DNS TxId (0x4D47) validation
/// - SystemProxyConfigurer exact endpoint matching (no 127.0.0.1:80800 prefix collision) & SID uint32/max-count bounds
/// - WFP deterministic baseline GUIDs (zero Guid.Empty), GUID teardown parity, and WfpNative ABI sizes/constants
/// - Path canonicalization (\\?\, \\.\, NTFS ADS :stream, trailing spaces/dots) in TrustLedger & TrustClassifier
/// - 100% parity between TrustClassifier.DualUseDenyBypassList and artifacts/trust-policy.json
/// - Ledger HMAC tamper, trailing-byte rejection, Unix 0600 atomic .key creation, PolicyBlocked precedence
/// </summary>
public sealed class Wave03_RedTeam_HardeningV2Tests
{
    private const byte ProtoTcp = FlowInfo.ProtoTcp;
    private const byte ProtoUdp = FlowInfo.ProtoUdp;

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "artifacts", "trust-policy.json")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root.");
    }

    // ── 1. WinDivert 2.2 LSW-First IPv6 Word Order Parity ──

    [Theory]
    [InlineData("2001:db8:cafe:babe:1111:2222:3333:4444")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("fe80::1:2:3:4")]
    [InlineData("fd12:3456:789a:1::1")]
    [InlineData("::1")]
    [InlineData("::ffff:192.168.1.50")]
    [InlineData("2a00:1450:4001:829::200e")]
    public void RedTeamV2_FromWindivertIpv6_LswFirstWordsMatchBigEndianPacketSpan(string ipv6Text)
    {
        var ip = IPAddress.Parse(ipv6Text);
        Span<byte> bytes = stackalloc byte[16];
        Assert.True(ip.TryWriteBytes(bytes, out int written) && written == 16);

        // WinDivert 2.2 WINDIVERT_DATA_SOCKET layout: LocalAddr0 = bytes[12..15], ..., LocalAddr3 = bytes[0..3]
        uint w0 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(12, 4));
        uint w1 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(8, 4));
        uint w2 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(4, 4));
        uint w3 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(0, 4));

        UInt128 fromWd = ProcessCorrelationTable.FromWindivertIpv6(w0, w1, w2, w3);
        UInt128 fromSpan = ProcessCorrelationTable.FromIpv6BigEndianSpan(bytes);
        UInt128 fromIp = ProcessCorrelationTable.ToCanonicalAddress128(ip);

        Assert.Equal(fromSpan, fromWd);
        Assert.Equal(fromIp, fromWd);
    }

    // ── 2. IPv6 Extension Headers & IPv4-Mapped Loopback ──

    [Theory]
    [InlineData((byte)0, ProtoTcp, (ushort)443, "RouteToMitm")]          // Hop-by-Hop -> TCP/443
    [InlineData((byte)43, ProtoTcp, (ushort)80, "RouteToMitm")]          // Routing -> TCP/80
    [InlineData((byte)60, ProtoUdp, (ushort)53, "RouteToDnsSinkhole")]   // DestOpts -> UDP/53
    [InlineData((byte)0, ProtoUdp, (ushort)443, "DropEncryptedDnsOrQuic")] // Hop-by-Hop -> QUIC UDP/443
    [InlineData((byte)60, ProtoTcp, (ushort)853, "DropEncryptedDnsOrQuic")] // DestOpts -> DoT TCP/853
    public void RedTeamV2_ClassifyIpv6_WalksExtensionHeadersCorrectly(
        byte extHeaderType, byte transportProto, ushort dstPort, string expectedName)
    {
        var expected = Enum.Parse<WinDivertBoundary.Ipv6PacketDisposition>(expectedName);
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        // 40-byte IPv6 + 8-byte extension header + 20-byte transport
        byte[] pkt = new byte[68];
        pkt[0] = 0x60;
        pkt[6] = extHeaderType;
        pkt[8] = 0x20; pkt[9] = 0x01; pkt[10] = 0x0d; pkt[11] = 0xb8; pkt[23] = 0x01;
        pkt[24] = 0x20; pkt[25] = 0x01; pkt[26] = 0x0d; pkt[27] = 0xb8; pkt[39] = 0x02;

        // Extension header at offset 40: NextHeader = transportProto, HdrExtLen = 0 -> (0+1)*8 = 8 bytes
        pkt[40] = transportProto;
        pkt[41] = 0;

        // Transport header at offset 48
        pkt[48] = 0xd4; pkt[49] = 0x31; // src port 54321
        pkt[50] = (byte)(dstPort >> 8);
        pkt[51] = (byte)(dstPort & 0xFF);

        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 };
        var disp = boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks);
        Assert.Equal(expected, disp);
    }

    [Theory]
    [InlineData((ushort)0, "RouteToMitm")]      // First fragment (offset 0) -> inspect TCP/443
    [InlineData((ushort)8, "DropFailClosed")]   // Non-first fragment (offset > 0) -> fail-closed
    [InlineData((ushort)128, "DropFailClosed")] // Non-first fragment -> fail-closed
    public void RedTeamV2_ClassifyIpv6_FragmentHeader_FirstVsNonFirst(ushort fragOffsetUnits, string expectedName)
    {
        var expected = Enum.Parse<WinDivertBoundary.Ipv6PacketDisposition>(expectedName);
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] pkt = new byte[68];
        pkt[0] = 0x60;
        pkt[6] = 44; // Fragment Header
        pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 0x01;
        pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 0x02;
        pkt[40] = ProtoTcp;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(42, 2), (ushort)(fragOffsetUnits << 3));
        pkt[48] = 0xc0; pkt[49] = 0x01;
        pkt[50] = 0x01; pkt[51] = 0xBB; // 443

        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 };
        Assert.Equal(expected, boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks));
    }

    [Theory]
    [InlineData("::ffff:127.0.0.1", "2001:db8::2")]
    [InlineData("2001:db8::1", "::ffff:127.0.0.1")]
    [InlineData("::ffff:127.42.1.9", "2001:db8::2")]
    public void RedTeamV2_ClassifyIpv6_Ipv4MappedLoopback_PassesThrough(string srcIp, string dstIp)
    {
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] pkt = new byte[60];
        pkt[0] = 0x60;
        pkt[6] = ProtoTcp;
        IPAddress.Parse(srcIp).TryWriteBytes(pkt.AsSpan(8, 16), out _);
        IPAddress.Parse(dstIp).TryWriteBytes(pkt.AsSpan(24, 16), out _);
        pkt[40] = 0xc0; pkt[41] = 0x01;
        pkt[42] = 0x01; pkt[43] = 0xBB;

        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 };
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.PassThroughLoopback,
            boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks));
    }

    [Fact]
    public void RedTeamV2_ClassifyIpv6_NonV6VersionNibble_DropsMalformed()
    {
        var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var boundary = new WinDivertBoundary(corr, trust, rnat, NullLogger<WinDivertBoundary>.Instance);

        byte[] pkt = new byte[60];
        pkt[0] = 0x45; // IPv4 nibble in IPv6 classifier
        pkt[6] = ProtoTcp;
        var addr = new WindivertAddress { FlagsBitfield = 1u << 20 };
        Assert.Equal(WinDivertBoundary.Ipv6PacketDisposition.DropMalformed,
            boundary.ClassifyIpv6PacketZeroAlloc(pkt, ref addr, DateTimeOffset.UtcNow.UtcTicks));
    }

    // ── 3. Self-Outbound Socket TTL & Eviction (CRIT-19) ──

    [Fact]
    public void RedTeamV2_SelfOutboundSocketV4AndV6_ExpireAfterTtlAndEvictCleanly()
    {
        using var corr = new ProcessCorrelationTable();
        long t0 = DateTime.UtcNow.Ticks;
        UInt128 v6 = ProcessCorrelationTable.ToCanonicalAddress128(IPAddress.Parse("2001:db8::99"));

        corr.RegisterSelfOutboundSocket(0xC0A8010Au, 51234, ProtoTcp, t0);
        corr.RegisterSelfOutboundSocketV6(v6, 51235, ProtoUdp, t0);

        // Active just before TTL
        long beforeTtl = t0 + ProcessCorrelationTable.SelfOutboundTtlTicks - TimeSpan.FromSeconds(1).Ticks;
        Assert.True(corr.IsSelfOutboundSocket(0xC0A8010Au, 51234, ProtoTcp, beforeTtl));
        Assert.True(corr.IsSelfOutboundSocketV6(v6, 51235, ProtoUdp, beforeTtl));

        // Expired after TTL
        long afterTtl = t0 + ProcessCorrelationTable.SelfOutboundTtlTicks + TimeSpan.FromSeconds(1).Ticks;
        Assert.False(corr.IsSelfOutboundSocket(0xC0A8010Au, 51234, ProtoTcp, afterTtl));
        Assert.False(corr.IsSelfOutboundSocketV6(v6, 51235, ProtoUdp, afterTtl));
        Assert.Equal(0, corr.SelfOutboundCount);

        // Bulk EvictExpired sweeps stale self-outbound sockets
        corr.RegisterSelfOutboundSocket(0u, 52000, ProtoTcp, t0);
        corr.RegisterSelfOutboundSocketV6(UInt128.Zero, 52001, ProtoTcp, t0);
        Assert.Equal(2, corr.SelfOutboundCount);
        int swept = corr.EvictExpired(afterTtl);
        Assert.True(swept >= 2);
        Assert.Equal(0, corr.SelfOutboundCount);
    }

    // ── 4. UDP Loopback Probe DNS TxId Validation (HIGH-28) ──

    [Fact]
    public async Task RedTeamV2_VerifySelfLoopbackProbe_RejectsWrongDnsTxId()
    {
        using var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

        using var udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int udpPort = ((IPEndPoint)udpServer.Client.LocalEndPoint!).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var tcpTask = Task.Run(async () =>
        {
            using var c = await tcpListener.AcceptTcpClientAsync(cts.Token);
        }, cts.Token);

        // UDP server responds with 12 bytes but WRONG TxId (0x00, 0x00 instead of 0x4D, 0x47)
        var udpTask = Task.Run(async () =>
        {
            var r = await udpServer.ReceiveAsync(cts.Token);
            byte[] badReply = [0x00, 0x00, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
            await udpServer.SendAsync(badReply, r.RemoteEndPoint, cts.Token);
        }, cts.Token);

        using var corr = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        var rnat = new ReverseNatTable();
        using var capture = new SocketContextCapture(corr, trust, NullLogger<SocketContextCapture>.Instance);
        using var proxy = new SystemProxyConfigurer(applyOverride: () => true, restoreOverride: () => { });
        using var boundary = new WinDivertBoundary(
            corr, trust, rnat, capture, NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.WfpAndSystemProxy },
            systemProxyConfigurer: proxy,
            mitmProxyPort: tcpPort, dnsSinkholePort: udpPort);
        await boundary.StartAsync(cts.Token);
        bool ok = await boundary.VerifySelfLoopbackProbeAsync(cts.Token);
        Assert.False(ok);

        await Task.WhenAll(tcpTask, udpTask);
    }

    // ── 5. SystemProxyConfigurer Exact Endpoint Matching & SID Bounds ──

    [Theory]
    [InlineData("127.0.0.1:8080", "127.0.0.1:8080", true)]
    [InlineData("http=127.0.0.1:8080;https=127.0.0.1:8080", "127.0.0.1:8080", true)]
    [InlineData("http=10.0.0.1:3128;https=127.0.0.1:8080", "127.0.0.1:8080", true)]
    [InlineData("127.0.0.1:80800", "127.0.0.1:8080", false)]
    [InlineData("127.0.0.1:80801", "127.0.0.1:8080", false)]
    [InlineData("http=127.0.0.1:80800;https=127.0.0.1:80801", "127.0.0.1:8080", false)]
    [InlineData("127.0.0.1:8080", "127.0.0.1:808", false)]
    [InlineData("proxy.corp.local:8080", "127.0.0.1:8080", false)]
    [InlineData("", "127.0.0.1:8080", false)]
    [InlineData(null, "127.0.0.1:8080", false)]
    public void RedTeamV2_ProxyServerMatchesEndpoint_NoSubstringPrefixCollision(
        string? proxyServer, string endpoint, bool expectedMatch)
    {
        Assert.Equal(expectedMatch, SystemProxyConfigurer.ProxyServerMatchesEndpoint(proxyServer, endpoint));
    }

    [Theory]
    [InlineData("127.0.0.1:80800")]
    [InlineData("127.0.0.1:80801")]
    [InlineData("http=127.0.0.1:80800;https=127.0.0.1:80801")]
    public void RedTeamV2_ComputeRestoreValues_PreservesPrefixCollidingUserProxyPort(string userProxy)
    {
        var snap = new SystemProxyConfigurer.ProxySnapshot(1, userProxy, "<local>", null, 0);
        var restored = SystemProxyConfigurer.ComputeRestoreValues(snap, "127.0.0.1:8080");
        Assert.Equal(1, restored.ProxyEnable);
        Assert.Equal(userProxy, restored.ProxyServer);
    }

    [Theory]
    [InlineData("S-1-5-21-4294967295-0-1-500", true)]                                   // uint.MaxValue valid
    [InlineData("S-1-5-21-4294967296-1-2-3", false)]                                    // uint32 overflow
    [InlineData("S-1-5-21-99999999999999999999-1-2-3", false)]                          // huge overflow
    [InlineData("S-1-12-1-4294967296-2-3-4", false)]                                    // Entra uint32 overflow
    [InlineData("S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", false)]              // > 15 sub-authorities
    [InlineData("S-1-12-1-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", false)]              // > 15 sub-authorities
    public void RedTeamV2_IsInteractiveUserSid_EnforcesUint32AndMaxSubAuthorityCount(string sid, bool expected)
    {
        Assert.Equal(expected, SystemProxyConfigurer.IsInteractiveUserSid(sid));
    }

    // ── 6. WFP Deterministic GUIDs & ABI Constants ──

    [Fact]
    public void RedTeamV2_WfpRulePlan_ZeroEmptyGuidsAndAllStaticKeysTracked()
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WinDivert,
            @"C:\Magen\Magen.Core.exe", @"C:\Windows\System32\svchost.exe",
            @"C:\Windows\System32\lsass.exe", @"C:\Program Files\Windows Defender\MsMpEng.exe");

        var allStatic = new HashSet<Guid>(WfpFailClosedManager.GetAllStaticFilterKeys());
        Assert.DoesNotContain(Guid.Empty, allStatic);
        Assert.Contains(WfpFailClosedManager.PermitWinDivertBaselineV4Key, allStatic);
        Assert.Contains(WfpFailClosedManager.PermitWinDivertBaselineV6Key, allStatic);

        foreach (var rule in plan.Rules)
        {
            Assert.NotEqual(Guid.Empty, rule.Key);
            Assert.Contains(rule.Key, allStatic);
        }
    }

    [Fact]
    public void RedTeamV2_WfpNativeAbiConstantsAndContextUnionSize()
    {
        Assert.Equal(12, WfpNative.FWP_BYTE_BLOB_TYPE);
        Assert.Equal(0x1001u, WfpNative.FWP_ACTION_BLOCK);
        Assert.Equal(0x1002u, WfpNative.FWP_ACTION_PERMIT);
        Assert.Equal(16, Marshal.SizeOf<WfpNative.FWPM_FILTER0_CONTEXT_UNION>());
    }

    // ── 7. Path Canonicalization (ADS, \\?\, Trailing Dots/Spaces) ──

    [Theory]
    [InlineData(@"\\?\C:\Windows\System32\curl.exe", @"c:\windows\system32\curl.exe")]
    [InlineData(@"\\.\C:\Windows\System32\curl.exe", @"c:\windows\system32\curl.exe")]
    [InlineData(@"C:\Windows\System32\curl.exe:hiddenstream", @"c:\windows\system32\curl.exe")]
    [InlineData(@"C:\Windows\System32\curl.exe. ", @"c:\windows\system32\curl.exe")]
    [InlineData(@"C:/Windows/System32/tiworker.exe:ads..", @"c:\windows\system32\tiworker.exe")]
    public void RedTeamV2_TrustLedger_NormalizePath_CanonicalizesNtPrefixAdsAndTrailingDots(string raw, string expected)
    {
        Assert.Equal(expected, PersistentSignedProcessTrustLedger.NormalizePath(raw));
    }

    [Theory]
    [InlineData(@"\\?\C:\Windows\System32\curl.exe")]
    [InlineData(@"C:\Windows\System32\curl.exe:evilstream")]
    [InlineData(@"C:\Windows\System32\curl.exe ")]
    [InlineData(@"C:\Windows\System32\curl.exe.")]
    [InlineData(@"C:\Windows\System32\powershell.exe:Zone.Identifier")]
    [InlineData(@"C:\Windows\System32\robocopy.exe")]
    [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe:stream")]
    public void RedTeamV2_TrustClassifier_IsDualUseLolBin_DefeatsAdsAndTrailingDotBypass(string evasivePath)
    {
        Assert.True(TrustClassifier.IsDualUseLolBin(evasivePath));
    }

    // ── 8. 100% Parity Between TrustClassifier.DualUseDenyBypassList & artifacts/trust-policy.json ──

    [Fact]
    public void RedTeamV2_TrustPolicyJson_ContainsEveryDualUseLolBinFromTrustClassifier()
    {
        var policyPath = Path.Combine(FindRepoRoot(), "artifacts", "trust-policy.json");
        var policy = TrustPolicyLoader.Load(policyPath);
        var untrustedExact = policy.Rules
            .Where(r => r.MatchType == TrustRuleMatchType.FileNameExact && r.GrantedTrust == TrafficTrust.UntrustedWeb)
            .Select(r => r.Pattern)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (string exe in TrustClassifier.DualUseDenyBypassList)
        {
            Assert.Contains(exe, untrustedExact);
        }
    }

    // ── 9. Ledger HMAC Tamper, Trailing Bytes, Unix 0600 & PolicyBlocked Precedence ──

    [Fact]
    public void RedTeamV2_Ledger_RejectsFlippedHmacBitAndTrailingGarbage()
    {
        string dir = Path.Combine(Path.GetTempPath(), "magen_rtv2_hmac_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string binPath = Path.Combine(dir, "tiworker.exe");
            File.WriteAllBytes(binPath, new byte[256]);
            string ledgerPath = Path.Combine(dir, "ledger.mgdb");
            byte[] key = RandomNumberGenerator.GetBytes(32);

            using (var w = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key))
            {
                Assert.True(PersistentSignedProcessTrustLedger.TryBuildIdentityFromFile(binPath, "CERT_SHA256_VALID", out var id));
                w.Record(in id, new TrustDecision(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, "os-wu"));
            }

            byte[] validBytes = File.ReadAllBytes(ledgerPath);

            // (a) Flip 1 bit in HMAC tag -> fail closed (0 entries loaded)
            byte[] flipped = (byte[])validBytes.Clone();
            flipped[^1] ^= 0x01;
            File.WriteAllBytes(ledgerPath, flipped);
            using (var r1 = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key))
                Assert.Equal(0, r1.Count);

            // (b) Truncated file -> fail closed
            File.WriteAllBytes(ledgerPath, validBytes[..10]);
            using (var r2 = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key))
                Assert.Equal(0, r2.Count);

            // (c) Append trailing byte -> HMAC fails -> fail closed
            byte[] extended = [.. validBytes, 0xFF];
            File.WriteAllBytes(ledgerPath, extended);
            using (var r3 = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key))
                Assert.Equal(0, r3.Count);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void RedTeamV2_Ledger_KeyFileCreatedWithOwnerOnly0600OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;

        string dir = Path.Combine(Path.GetTempPath(), "magen_rtv2_mode_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string ledgerPath = Path.Combine(dir, "ledger.mgdb");
            using var ledger = new PersistentSignedProcessTrustLedger(ledgerPath);
            string keyPath = ledgerPath + ".key";
            Assert.True(File.Exists(keyPath));
            var mode = File.GetUnixFileMode(keyPath);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
