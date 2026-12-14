using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Mega02_L1DnsRoutingSniAndProtocols;

/// <summary>
/// Mega-QA Suite 02 (M02-001..M02-072): Exhaustive verification of every Layer L1 DNS,
/// heuristic, sinkhole, Ed25519 signature, Radix/URL-prefix rule store, UnifiedFastAccessGate,
/// TrafficRouter, ReverseNatTable, PacketOps/PacketView, and TLS SniExtractor component.
/// </summary>
[Trait("Suite", "Mega02")]
public sealed class L1DnsRoutingSniAndProtocolsTests
{
    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private static string CreateTempDir(string tag)
    {
        string path = Path.Combine(Path.GetTempPath(), $"magen_m02_{tag}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch
        {
            // Best-effort temp cleanup.
        }
    }

    private static byte[] BuildDnsQuery(string domain, ushort qType = 1, ushort txid = 0x1234, ushort qdCount = 1)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], txid);
        hdr[2] = 0x01; // RD=1
        hdr[3] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], qdCount);
        ms.Write(hdr);

        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0x00);

        Span<byte> qtail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qtail[0..2], qType);
        BinaryPrimitives.WriteUInt16BigEndian(qtail[2..4], 1); // IN
        ms.Write(qtail);
        return ms.ToArray();
    }

    private static byte[] EncodeWireName(string domain)
    {
        using var ms = new MemoryStream();
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0x00);
        return ms.ToArray();
    }

    private static byte[] BuildDnsCnameResponse(string queryDomain, params string[] cnameTargets)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], 0x4321);
        hdr[2] = 0x81; // QR=1, RD=1
        hdr[3] = 0x80; // RA=1, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[6..8], (ushort)cnameTargets.Length);
        ms.Write(hdr);

        // Question
        ms.Write(EncodeWireName(queryDomain));
        ms.Write([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Answer CNAME RRs
        Span<byte> rdLen = stackalloc byte[2];
        foreach (var target in cnameTargets)
        {
            ms.Write([0xC0, 0x0C]); // Name pointer to question
            ms.Write([0x00, 0x05, 0x00, 0x01]); // TYPE=CNAME, CLASS=IN
            ms.Write([0x00, 0x00, 0x00, 0x3C]); // TTL=60
            byte[] rdata = EncodeWireName(target);
            BinaryPrimitives.WriteUInt16BigEndian(rdLen, (ushort)rdata.Length);
            ms.Write(rdLen);
            ms.Write(rdata);
        }

        return ms.ToArray();
    }

    private static byte[] BuildIpv4TcpPacket(
        uint srcIpHostOrder, ushort srcPort, uint dstIpHostOrder, ushort dstPort,
        byte[]? payload = null, ushort flagsFrag = 0)
    {
        payload ??= Encoding.ASCII.GetBytes("HELLO");
        int totalLen = 20 + 20 + payload.Length;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), flagsFrag);
        pkt[8] = 64; // TTL
        pkt[9] = FlowInfo.ProtoTcp;
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIpHostOrder);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIpHostOrder);

        // TCP header @ offset 20
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        pkt[32] = 0x50; // DataOffset = 5 (20 bytes)
        pkt[33] = 0x18; // PSH+ACK
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(34, 2), 65535);
        payload.CopyTo(pkt, 40);

        PacketOps.RecalculateChecksums(pkt, 20);
        return pkt;
    }

    private static byte[] BuildIpv4UdpPacket(
        uint srcIpHostOrder, ushort srcPort, uint dstIpHostOrder, ushort dstPort,
        byte[]? payload = null, ushort flagsFrag = 0)
    {
        payload ??= Encoding.ASCII.GetBytes("DNSQ");
        int udpLen = 8 + payload.Length;
        int totalLen = 20 + udpLen;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), flagsFrag);
        pkt[8] = 64;
        pkt[9] = FlowInfo.ProtoUdp;
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIpHostOrder);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIpHostOrder);

        // UDP header @ offset 20
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)udpLen);
        payload.CopyTo(pkt, 28);

        PacketOps.RecalculateChecksums(pkt, 20);
        return pkt;
    }

    private static byte[] BuildClientHelloWithExtensions(params (ushort ExtType, byte[] Data)[] extensions)
    {
        using var extMs = new MemoryStream();
        Span<byte> hdr = stackalloc byte[4];
        foreach (var (extType, data) in extensions)
        {
            BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], extType);
            BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], (ushort)data.Length);
            extMs.Write(hdr);
            extMs.Write(data);
        }
        byte[] extBytes = extMs.ToArray();

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]); // TLS 1.2 legacy version
        body.Write(new byte[32]); // Random
        body.WriteByte(0x00); // SessionId length = 0
        body.Write([0x00, 0x02, 0x13, 0x01]); // 1 cipher suite (TLS_AES_128_GCM_SHA256)
        body.Write([0x01, 0x00]); // 1 compression method (null)
        if (extensions.Length > 0)
        {
            Span<byte> extLenBuf = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(extLenBuf, (ushort)extBytes.Length);
            body.Write(extLenBuf);
            body.Write(extBytes);
        }
        byte[] bodyBytes = body.ToArray();

        using var record = new MemoryStream();
        int hsLen = bodyBytes.Length;
        int recLen = 4 + hsLen;
        record.Write([0x16, 0x03, 0x01]);
        Span<byte> recLenBuf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(recLenBuf, (ushort)recLen);
        record.Write(recLenBuf);
        record.WriteByte(0x01); // ClientHello
        record.WriteByte((byte)((hsLen >> 16) & 0xFF));
        record.WriteByte((byte)((hsLen >> 8) & 0xFF));
        record.WriteByte((byte)(hsLen & 0xFF));
        record.Write(bodyBytes);
        return record.ToArray();
    }

    private static byte[] BuildSniExtensionPayload(params (byte NameType, byte[] HostBytes)[] entries)
    {
        using var listMs = new MemoryStream();
        Span<byte> lenBuf = stackalloc byte[2];
        foreach (var (nameType, hostBytes) in entries)
        {
            listMs.WriteByte(nameType);
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)hostBytes.Length);
            listMs.Write(lenBuf);
            listMs.Write(hostBytes);
        }
        byte[] listBytes = listMs.ToArray();
        byte[] result = new byte[2 + listBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(0, 2), (ushort)listBytes.Length);
        listBytes.CopyTo(result, 2);
        return result;
    }

    // =========================================================================
    // 1. DomainVerdictEngine (M02-001 .. M02-012)
    // =========================================================================

    [Theory]
    [InlineData("WWW.EXAMPLE.COM.", "example.com")]
    [InlineData("  Sub.Domain.Co.IL.  ", "sub.domain.co.il")]
    [InlineData("münchen.de", "xn--mnchen-3ya.de")]
    [InlineData("   ", "")]
    public void M02_001_DomainVerdictEngine_NormalizeHandlesCaseWwwTrailingDotAndIdnPunycode(string raw, string expected)
    {
        // Expected: L1 DomainVerdictEngine.Normalize strips whitespace/trailing-dot/www. and encodes non-ASCII to Punycode.
        Assert.Equal(expected, DomainVerdictEngine.Normalize(raw));
    }

    [Fact]
    public void M02_002_DomainVerdictEngine_BlacklistStrictlyWinsOverWhitelistOnCollision()
    {
        var blacklist = BinaryFuseFilter.Create(["conflict.org"]);
        var whitelist = BinaryFuseFilter.Create(["conflict.org"]);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(blacklist, rules, allowedFilter: whitelist);

        var decision = engine.EvaluateDetailed("conflict.org");

        // Expected: L1 DomainVerdictEngine checks legacy blacklist before whitelist so collision resolves to Block.
        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal(DnsDecisionSource.LegacyBlacklist, decision.Source);
    }

    [Fact]
    public void M02_003_DomainVerdictEngine_LegacyBlacklistWalksParentSuffixesDns04()
    {
        var blacklist = BinaryFuseFilter.Create(["blocked-parent.org"]);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(blacklist, rules);

        var decision = engine.EvaluateDetailed("a.b.c.blocked-parent.org");

        // Expected: L1 DomainVerdictEngine DNS-04 parent-suffix walk blocks nested subdomain under blacklisted parent.
        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal(DnsDecisionSource.LegacyBlacklist, decision.Source);
    }

    [Fact]
    public void M02_004_DomainVerdictEngine_DynamicListStoreOverridesStaticRulesAndBlacklist()
    {
        var profile = IntensityProfile.FromIntensity(50);
        var gov = new ResourceGovernor(profile);
        using var dyn = new DynamicListStore(gov);
        long now = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero).UtcTicks;

        dyn.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry(
            "override-allow.org", false, DynamicListStore.PriorityAdmin, "admin",
            new DateTimeOffset(now, TimeSpan.Zero), new DateTimeOffset(now, TimeSpan.Zero).AddDays(7), "approved"), now);

        using var rules = new RadixRuleSet();
        rules.Block("override-allow.org");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(["override-allow.org"]), rules, dynamicLists: dyn, nowTicks: () => now);

        var decision = engine.EvaluateDetailed("override-allow.org");

        // Expected: L1 DomainVerdictEngine gives DynamicListStore highest precedence over Radix and Blacklist.
        Assert.Equal(VerdictKind.Allow, decision.Verdict);
        Assert.Equal(DnsDecisionSource.DynamicOverride, decision.Source);
    }

    [Fact]
    public void M02_005_DomainVerdictEngine_CategorizedDualUseReturnsUnclearAt50AndBlockAt95()
    {
        var provider = new CategorizedDnsIndexProvider();
        provider.Swap(CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("ugc-cloud.example", DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("gov-health.gov.il", DnsCategory.IlEssential),
        ]));

        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, categorizedIndex: provider);

        var ugc50 = engine.EvaluateDetailed("ugc-cloud.example", activeIntensityOverride: 50);
        var ugc95 = engine.EvaluateDetailed("ugc-cloud.example", activeIntensityOverride: 95);
        var gov100 = engine.EvaluateDetailed("gov-health.gov.il", activeIntensityOverride: 100);

        // Expected: L1 DualUseRequireDeepInspect returns Unclear at intensity 50 (forces MITM) and Block at 95; IlEssential stays Allow at 100.
        Assert.Equal(VerdictKind.Unclear, ugc50.Verdict);
        Assert.Equal(DnsDecisionSource.CategorizedIndex, ugc50.Source);
        Assert.Equal(VerdictKind.Block, ugc95.Verdict);
        Assert.Equal(VerdictKind.Allow, gov100.Verdict);
    }

    [Fact]
    public void M02_006_DomainVerdictEngine_PolicyChangedEventAdvancesEpochAndEnforcesWhitelistOnlyMode()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 50.0);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: coordinator);

        var at50 = engine.EvaluateDetailed("unknown-benign-site.org");
        coordinator.UpdateIntensity(100.0); // MehadrinAbsolute -> WhitelistOnlyMode = true
        var at100 = engine.EvaluateDetailed("unknown-benign-site.org");

        // Expected: L1 DomainVerdictEngine returns Unclear at 50, then auto-advances epoch on PolicyChanged and blocks unknown domains in WhitelistOnlyMode (100).
        Assert.Equal(VerdictKind.Unclear, at50.Verdict);
        Assert.Equal(VerdictKind.Block, at100.Verdict);
        Assert.Equal(DnsDecisionSource.UnifiedPolicy, at100.Source);
    }

    [Fact]
    public void M02_007_DomainVerdictEngine_BlocksShortFormVideoWhenUnifiedPolicyRequiresIt()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 55.0); // ReligiousNational -> BlockShortFormVideoDomains = true
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: coordinator);

        var decision = engine.EvaluateDetailed("cdn.tiktok.com");

        // Expected: L1 DomainVerdictEngine blocks ShortFormVideo suffixes under ReligiousNational+ policy.
        Assert.Equal(VerdictKind.Block, decision.Verdict);
        Assert.Equal(DnsCategory.ShortFormVideo, decision.Categories);
        Assert.Equal(DnsDecisionSource.UnifiedPolicy, decision.Source);
    }

    [Fact]
    public void M02_008_DomainVerdictEngine_RecordLearnedVerdictPersistsToBlindIndexedDiskStore()
    {
        string dir = CreateTempDir("dve_learned");
        try
        {
            using var disk = new ShardedDiskVerdictStore(dir, maxDiskBytes: 512 * 1024, shardCount: 4);
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, diskVerdictStore: disk);

            engine.RecordLearnedVerdict("learned-phish.org", ActionDirective.BlockConnection, intensityBucket: 40);
            var decision = engine.EvaluateDetailed("learned-phish.org", activeIntensityOverride: 50);

            // Expected: L1 DomainVerdictEngine RecordLearnedVerdict writes blind-indexed entry retrieved from DiskVerdictStore.
            Assert.Equal(VerdictKind.Block, decision.Verdict);
            Assert.Equal(DnsDecisionSource.DiskVerdictStore, decision.Source);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 2. DnsHeuristicAnalyzer (M02-009 .. M02-020)
    // =========================================================================

    [Theory]
    [InlineData("site.xxx")]
    [InlineData("site.porn")]
    [InlineData("site.adult")]
    [InlineData("site.sex")]
    [InlineData("site.sexy")]
    public void M02_009_DnsHeuristicAnalyzer_ExplicitAdultTldsAlwaysBlockEvenAtIntensityZero(string domain)
    {
        var d = DnsHeuristicAnalyzer.Analyze(domain, intensity: 0.0);

        // Expected: L1 DnsHeuristicAnalyzer blocks explicit adult TLDs at intensity 0 with DnsCategory.Adult.
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(DnsCategory.Adult, d.Categories);
        Assert.Equal(DnsDecisionSource.HeuristicAnalyzer, d.Source);
    }

    [Theory]
    [InlineData("video-hub.tube")]
    [InlineData("security.cam")]
    [InlineData("traffic.cams")]
    [InlineData("weather-livecam.org")]
    public void M02_010_DnsHeuristicAnalyzer_AmbiguousMediaTldsEmitSoftPriorNotHardBlock(string domain)
    {
        var d = DnsHeuristicAnalyzer.Analyze(domain, intensity: 70.0);

        // Expected: L1 DnsHeuristicAnalyzer emits Soft Prior (VerdictKind.Unclear, RiskScore ~0.62) for .tube/.cam/.cams/livecam instead of false-blocking.
        Assert.Equal(VerdictKind.Unclear, d.Verdict);
        Assert.InRange(d.RiskScore, 0.55, 0.70);
    }

    [Theory]
    [InlineData("royal.casino")]
    [InlineData("sports.bet")]
    [InlineData("texas.poker")]
    public void M02_011_DnsHeuristicAnalyzer_GamblingTldsRespectIntensityThreshold15(string domain)
    {
        var low = DnsHeuristicAnalyzer.Analyze(domain, intensity: 10.0);
        var high = DnsHeuristicAnalyzer.Analyze(domain, intensity: 20.0);

        // Expected: L1 DnsHeuristicAnalyzer leaves gambling TLDs Unclear below intensity 15 and Blocks at >=15.
        Assert.Equal(VerdictKind.Unclear, low.Verdict);
        Assert.Equal(VerdictKind.Block, high.Verdict);
        Assert.Equal(DnsCategory.Gambling, high.Categories);
    }

    [Theory]
    [InlineData("essex.ac.uk")]
    [InlineData("cockpit-project.org")]
    [InlineData("thorny-problems.org")]
    [InlineData("scunthorpe.gov.uk")]
    [InlineData("classic-books.org")]
    [InlineData("therapist-directory.org")]
    public void M02_012_DnsHeuristicAnalyzer_ScunthorpeBenignDomainsAreNeverFalseBlocked(string safeDomain)
    {
        var d = DnsHeuristicAnalyzer.Analyze(safeDomain, intensity: 80.0);

        // Expected: L1 DnsHeuristicAnalyzer Scunthorpe-safe token boundary matcher returns Unclear for benign academic/tech domains.
        Assert.Equal(VerdictKind.Unclear, d.Verdict);
    }

    [Theory]
    [InlineData("my-pornhub-mirror.net", DnsCategory.Adult)]
    [InlineData("horny-chat.org", DnsCategory.Adult)]
    [InlineData("fast-unblockproxy.net", DnsCategory.DohVpnBypass)]
    [InlineData("best-freevpn.org", DnsCategory.DohVpnBypass)]
    [InlineData("doh-resolver.example.net", DnsCategory.DohVpnBypass)]
    public void M02_013_DnsHeuristicAnalyzer_DetectsLexicalAdultAndDohVpnBypassClones(string domain, DnsCategory expectedCategory)
    {
        var d = DnsHeuristicAnalyzer.Analyze(domain, intensity: 50.0);

        // Expected: L1 DnsHeuristicAnalyzer blocks zero-day adult and DoH/VPN proxy bypass lexical clones.
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(expectedCategory, d.Categories);
    }

    [Fact]
    public void M02_014_DnsHeuristicAnalyzer_BlocksMixedScriptIdnPunycodeHomograph()
    {
        var idn = new IdnMapping();
        // Latin 'p','y','p','a','l' mixed with Cyrillic 'а' (U+0430)
        string spoofedUnicode = "p\u0430ypal.com";
        string punycode = idn.GetAscii(spoofedUnicode).ToLowerInvariant();

        var d = DnsHeuristicAnalyzer.Analyze(punycode, intensity: 50.0);

        // Expected: L1 DnsHeuristicAnalyzer detects mixed Latin+Cyrillic IDN Punycode homograph as MalwarePhishing Block.
        Assert.StartsWith("xn--", punycode, StringComparison.Ordinal);
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, d.Categories);
        Assert.Contains("mixed-script", d.MatchedRule, StringComparison.Ordinal);
    }

    [Fact]
    public void M02_015_DnsHeuristicAnalyzer_BlocksMixedScriptLabelEvenAlongsideHebrewLabel()
    {
        var idn = new IdnMapping();
        // Per-label IDN check: legitimate Hebrew subdomain + mixed Cyrillic/Latin spoofed label -> MUST block!
        string multiLabelUnicode = "\u05E9\u05DC\u05D5\u05DD.\u0440\u0430ypal.com";
        string punycode = idn.GetAscii(multiLabelUnicode).ToLowerInvariant();

        var d = DnsHeuristicAnalyzer.Analyze(punycode, intensity: 50.0);

        // Expected: L1 DnsHeuristicAnalyzer per-label IDN check catches mixed-script spoofed label even when a sibling Hebrew label is present.
        Assert.Equal(VerdictKind.Block, d.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, d.Categories);
        Assert.Contains("mixed-script", d.MatchedRule, StringComparison.Ordinal);
    }

    [Fact]
    public void M02_016_DnsHeuristicAnalyzer_AllowsPureLegitimateHebrewIdnDomain()
    {
        var idn = new IdnMapping();
        string hebrewPunycode = idn.GetAscii("\u05E9\u05DC\u05D5\u05DD.co.il").ToLowerInvariant();

        var d = DnsHeuristicAnalyzer.Analyze(hebrewPunycode, intensity: 70.0);

        // Expected: L1 DnsHeuristicAnalyzer does not false-block legitimate pure Hebrew IDN Punycode domains.
        Assert.StartsWith("xn--", hebrewPunycode, StringComparison.Ordinal);
        Assert.Equal(VerdictKind.Unclear, d.Verdict);
    }

    [Fact]
    public void M02_017_DnsHeuristicAnalyzer_DetectsHighEntropyDgaDomainAtIntensity80()
    {
        // High entropy (>=3.85), consonant run >= 6, low vowel ratio, abused cheap TLD .xyz
        const string dgaDomain = "xk9q7z3m8v2b4n6p8w5r.xyz";
        var atLow = DnsHeuristicAnalyzer.Analyze(dgaDomain, intensity: 30.0);
        var atHigh = DnsHeuristicAnalyzer.Analyze(dgaDomain, intensity: 80.0);

        // Expected: L1 DnsHeuristicAnalyzer ignores DGA below intensity 45 and blocks high-entropy DGA as MalwarePhishing at 80.
        Assert.Equal(VerdictKind.Unclear, atLow.Verdict);
        Assert.Equal(VerdictKind.Block, atHigh.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, atHigh.Categories);
        Assert.StartsWith("dga:", atHigh.MatchedRule, StringComparison.Ordinal);
    }

    [Fact]
    public void M02_018_DnsHeuristicAnalyzer_ShannonEntropyAndSecondLevelLabelExtraction()
    {
        double lowH = DnsHeuristicAnalyzer.ComputeShannonEntropy("aaaaaaaaaa".AsSpan());
        double highH = DnsHeuristicAnalyzer.ComputeShannonEntropy("abcdefgh12345678".AsSpan());
        var sldIl = DnsHeuristicAnalyzer.ExtractSecondLevelLabel("sub.example.co.il".AsSpan());
        var sldCom = DnsHeuristicAnalyzer.ExtractSecondLevelLabel("sub.example.com".AsSpan());

        // Expected: L1 DnsHeuristicAnalyzer computes 0 entropy for constant string, 4.0 for 16 unique chars, and handles .co.il SLD.
        Assert.Equal(0.0, lowH, 3);
        Assert.Equal(4.0, highH, 3);
        Assert.Equal("example", sldIl.ToString());
        Assert.Equal("example", sldCom.ToString());
    }

    // =========================================================================
    // 3. DnsSinkholeResponder (M02-019 .. M02-028)
    // =========================================================================

    [Fact]
    public void M02_019_DnsSinkholeResponder_ParseQueryDomainValidAndMalformedGuards()
    {
        byte[] valid = BuildDnsQuery("sub.example.org", qType: 1);
        byte[] qdZero = BuildDnsQuery("sub.example.org", qType: 1, qdCount: 0);
        byte[] qdTwo = BuildDnsQuery("sub.example.org", qType: 1, qdCount: 2);
        byte[] truncated = new byte[10];

        // Expected: L1 DnsSinkholeResponder parses valid single-question DNS wire query and rejects QDCOUNT!=1 or truncated packets.
        Assert.Equal("sub.example.org", DnsSinkholeResponder.ParseQueryDomain(valid));
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(qdZero));
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(qdTwo));
        Assert.Null(DnsSinkholeResponder.ParseQueryDomain(truncated));
    }

    [Fact]
    public void M02_020_DnsSinkholeResponder_CreateSinkholeResponseHandlesA_Aaaa_AndTxtNxDomain()
    {
        byte[] qA = BuildDnsQuery("bad.org", DnsSinkholeResponder.QTypeA, txid: 0xAA55);
        byte[] qAaaa = BuildDnsQuery("bad.org", DnsSinkholeResponder.QTypeAaaa, txid: 0xBB66);
        byte[] qTxt = BuildDnsQuery("bad.org", qType: 16, txid: 0xCC77);

        byte[] rA = DnsSinkholeResponder.CreateSinkholeResponse(qA, ttlSeconds: 120);
        byte[] rAaaa = DnsSinkholeResponder.CreateSinkholeResponse(qAaaa, ttlSeconds: 120);
        byte[] rTxt = DnsSinkholeResponder.CreateSinkholeResponse(qTxt, ttlSeconds: 120);

        // Expected: L1 DnsSinkholeResponder answers A with 0.0.0.0 (ANCOUNT=1), AAAA with :: (ANCOUNT=1), and TXT with NXDOMAIN (RCODE=3).
        Assert.Equal(0xAA, rA[0]);
        Assert.Equal(0x55, rA[1]);
        Assert.Equal(1, (rA[6] << 8) | rA[7]); // ANCOUNT=1
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, rA[^4..]);

        Assert.Equal(1, (rAaaa[6] << 8) | rAaaa[7]);
        Assert.Equal(new byte[16], rAaaa[^16..]);

        Assert.Equal(3, rTxt[3] & 0x0F); // NXDOMAIN
        Assert.Equal(0, (rTxt[6] << 8) | rTxt[7]);
    }

    [Fact]
    public async Task M02_021_DnsSinkholeResponder_StripsType65HttpsAndType64SvcbEchQueriesToNoData()
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(engine, opts);

        byte[] qHttps = BuildDnsQuery("cloudflare.com", DnsSinkholeResponder.QTypeHttps);
        byte[] qSvcb = BuildDnsQuery("cloudflare.com", DnsSinkholeResponder.QTypeSvcb);

        byte[]? rHttps = await responder.HandleQueryAsync(qHttps, TestContext.Current.CancellationToken);
        byte[]? rSvcb = await responder.HandleQueryAsync(qSvcb, TestContext.Current.CancellationToken);

        // Expected: L1 DnsSinkholeResponder strips Type 65 (HTTPS/ECH) and Type 64 (SVCB) to NOERROR NODATA (ANCOUNT=0) and increments EchQueriesStripped.
        Assert.NotNull(rHttps);
        Assert.NotNull(rSvcb);
        Assert.Equal(0, rHttps[3] & 0x0F); // NOERROR
        Assert.Equal(0, (rHttps[6] << 8) | rHttps[7]); // ANCOUNT=0
        Assert.Equal(0, rSvcb[3] & 0x0F);
        Assert.Equal(0, (rSvcb[6] << 8) | rSvcb[7]);
        Assert.Equal(2L, responder.EchQueriesStripped);
    }

    [Fact]
    public async Task M02_022_DnsSinkholeResponder_DetectsMultiHopCnameCloakingChain()
    {
        using var rules = new RadixRuleSet();
        rules.Block("evil-tracker.bad.org");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(engine, opts);

        byte[] cnameResp = BuildDnsCnameResponse("metrics.clean-shop.org", "hop1.cdn-relay.net", "sub.evil-tracker.bad.org");
        var extracted = DnsSinkholeResponder.ExtractAnswerCnames(cnameResp);
        bool blocked = responder.HasBlockedCnameTarget(cnameResp, out var blockedTarget);

        // Expected: L1 DnsSinkholeResponder extracts full CNAME chain and flags blocked cloaked target.
        Assert.Equal(2, extracted.Count);
        Assert.True(blocked);
        Assert.Equal("sub.evil-tracker.bad.org", blockedTarget);
    }

    [Fact]
    public void M02_023_DnsSinkholeResponder_CompressionPointerInfiniteLoopDosTerminatesSafely()
    {
        // Craft a malicious DNS response where CNAME RDATA points to itself (infinite compression loop).
        using var ms = new MemoryStream();
        ms.Write([0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // Header: QD=1, AN=1
        ms.Write(EncodeWireName("loop.test"));
        ms.Write([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        ms.Write([0xC0, 0x0C]); // Answer name -> question
        ms.Write([0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02]); // TYPE=CNAME, RDLEN=2
        int rdataOffset = (int)ms.Position;
        // Self-referencing compression pointer pointing directly to rdataOffset!
        ms.WriteByte((byte)(0xC0 | ((rdataOffset >> 8) & 0x3F)));
        ms.WriteByte((byte)(rdataOffset & 0xFF));

        byte[] maliciousPacket = ms.ToArray();
        var cnames = DnsSinkholeResponder.ExtractAnswerCnames(maliciousPacket);

        // Expected: L1 DnsSinkholeResponder bounds compression jumps (<=16) and returns empty list without hanging or overflowing stack.
        Assert.Empty(cnames);
    }

    [Fact]
    public async Task M02_024_DnsSinkholeResponder_PlaceholderUpstreamFailsClosedWithNxDomain()
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = Constants.UpstreamDnsIpPlaceholder });
        await using var responder = new DnsSinkholeResponder(engine, opts);

        byte[] query = BuildDnsQuery("unknown-allowed.org", DnsSinkholeResponder.QTypeA);
        byte[]? resp = await responder.HandleQueryAsync(query, TestContext.Current.CancellationToken);

        // Expected: L1 DnsSinkholeResponder fails closed with NXDOMAIN (RCODE=3) when upstream is still TEST-NET placeholder.
        Assert.NotNull(resp);
        Assert.Equal(3, resp[3] & 0x0F);
    }

    [Fact]
    public async Task M02_025_DnsSinkholeResponder_ReportBlockFeedsFeedbackCacheForImmediateSinkhole()
    {
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(engine, opts);

        responder.Report("newly-caught.org", ActionDirective.BlockConnection);
        byte[]? resp = await responder.HandleQueryAsync(BuildDnsQuery("newly-caught.org"), TestContext.Current.CancellationToken);

        // Expected: L1 DnsSinkholeResponder records learned block and returns 0.0.0.0 sinkhole A answer.
        Assert.True(responder.TryGetLearned("newly-caught.org"));
        Assert.NotNull(resp);
        Assert.Equal(1, (resp[6] << 8) | resp[7]);
        Assert.Equal(new byte[] { 0, 0, 0, 0 }, resp[^4..]);
    }

    // =========================================================================
    // 4. DnsEd25519Verifier (M02-026 .. M02-031)
    // =========================================================================

    private const string Rfc8032PubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    private const string Rfc8032SigEmptyHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    private const string ManifestSigHex = "87cf41606eac4c785bc3c44086f53abd81f6f8efbadbb3c48494ac3bc7503d2a4d9656a942f0cb5525648f78549dc74810e479517ee614e4cb0f209e164a9a0c";
    private const string Rfc8032SpkiPem =
        "-----BEGIN PUBLIC KEY-----\n" +
        "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n" +
        "-----END PUBLIC KEY-----";

    [Fact]
    public void M02_026_DnsEd25519Verifier_ParsesValidSpkiPemAndRejectsGarbage()
    {
        bool ok = DnsEd25519Verifier.TryParsePublicKeyPem(Rfc8032SpkiPem, out var rawKey);
        bool badEmpty = DnsEd25519Verifier.TryParsePublicKeyPem("", out _);
        bool badGarbage = DnsEd25519Verifier.TryParsePublicKeyPem("not-base64!!!", out _);

        // Expected: L1 DnsEd25519Verifier extracts exact 32-byte key from RFC 8410 SPKI PEM and rejects malformed PEMs.
        Assert.True(ok);
        Assert.Equal(Convert.FromHexString(Rfc8032PubHex), rawKey);
        Assert.False(badEmpty);
        Assert.False(badGarbage);
    }

    [Fact]
    public void M02_027_DnsEd25519Verifier_VerifiesRfc8032VectorAndRejectsTamperedMessageOrSignature()
    {
        byte[] pub = Convert.FromHexString(Rfc8032PubHex);
        byte[] sigEmpty = Convert.FromHexString(Rfc8032SigEmptyHex);
        byte[] msg = Encoding.ASCII.GetBytes("magen-v3.7-dns-dataset-manifest");
        byte[] sigMsg = Convert.FromHexString(ManifestSigHex);

        byte[] tamperedSig = (byte[])sigMsg.Clone();
        tamperedSig[0] ^= 0x01;
        byte[] tamperedMsg = (byte[])msg.Clone();
        tamperedMsg[0] ^= 0x01;

        // Expected: L1 DnsEd25519Verifier accepts valid RFC 8032 Ed25519 signatures and rejects 1-bit tampered signature or payload.
        Assert.True(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sigEmpty, pub));
        Assert.True(DnsEd25519Verifier.Verify(msg, sigMsg, pub));
        Assert.False(DnsEd25519Verifier.Verify(msg, tamperedSig, pub));
        Assert.False(DnsEd25519Verifier.Verify(tamperedMsg, sigMsg, pub));
    }

    [Fact]
    public void M02_028_DnsEd25519Verifier_RejectsSmallOrderPublicKeyAndWrongLengths()
    {
        // Identity point (0, 1) encoded as 0x01 followed by 31 zero bytes is small-order ([8]A == Identity).
        byte[] identityPub = new byte[32];
        identityPub[0] = 0x01;
        byte[] sig = Convert.FromHexString(Rfc8032SigEmptyHex);

        // Expected: L1 DnsEd25519Verifier rejects small-order identity public key and truncated key/signature buffers.
        Assert.False(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sig, identityPub));
        Assert.False(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sig[..63], Convert.FromHexString(Rfc8032PubHex)));
        Assert.False(DnsEd25519Verifier.Verify(ReadOnlySpan<byte>.Empty, sig, new byte[16]));
    }

    [Fact]
    public void M02_029_DnsEd25519Verifier_VerifyFileValidatesSidecarSignatureOnDisk()
    {
        string dir = CreateTempDir("ed25519");
        try
        {
            string dataPath = Path.Combine(dir, "dataset.tsv");
            string sigPath = dataPath + ".sig";
            File.WriteAllBytes(dataPath, Encoding.ASCII.GetBytes("magen-v3.7-dns-dataset-manifest"));
            File.WriteAllBytes(sigPath, Convert.FromHexString(ManifestSigHex));

            byte[] pub = Convert.FromHexString(Rfc8032PubHex);
            bool valid = DnsEd25519Verifier.VerifyFile(dataPath, sigPath, pub);
            bool missing = DnsEd25519Verifier.VerifyFile(Path.Combine(dir, "missing.tsv"), null, pub);

            // Expected: L1 DnsEd25519Verifier.VerifyFile returns true for valid sidecar .sig and false for missing file.
            Assert.True(valid);
            Assert.False(missing);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 5. RadixRuleSet (M02-030 .. M02-034)
    // =========================================================================

    [Fact]
    public void M02_030_RadixRuleSet_LongestMatchPrecedenceSubdomainOverridesParent()
    {
        using var rules = new RadixRuleSet();
        rules.Block("bad-parent.org");
        rules.Allow("safe.bad-parent.org");
        rules.Allow("good-parent.org");
        rules.Block("ads.good-parent.org");

        // Expected: L1 RadixRuleSet applies deepest-match precedence in both directions (Allow overrides parent Block and Block overrides parent Allow).
        Assert.Equal(VerdictKind.Block, rules.Evaluate("bad-parent.org"));
        Assert.Equal(VerdictKind.Block, rules.Evaluate("other.bad-parent.org"));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("safe.bad-parent.org"));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("deep.safe.bad-parent.org"));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("good-parent.org"));
        Assert.Equal(VerdictKind.Block, rules.Evaluate("ads.good-parent.org"));
    }

    [Fact]
    public void M02_031_RadixRuleSet_SameNodeTiePreservesAllowPrecedence()
    {
        using var rules = new RadixRuleSet();
        rules.Block("tie.org");
        rules.Allow("tie.org");

        // Expected: L1 RadixRuleSet same-depth tie enforces Deny-Bias (Block beats Allow, SCR-20261214-17-v2) and tracks both rule counts.
        Assert.Equal(VerdictKind.Block, rules.Evaluate("WWW.TIE.ORG."));
        Assert.Equal(1, rules.BlockRules);
        Assert.Equal(1, rules.AllowRules);
    }

    [Fact]
    public void M02_032_RadixRuleSet_AtomicPublishReplacesGenerationCleanly()
    {
        using var live = new RadixRuleSet();
        live.Block("old.org");

        using var next = new RadixRuleSet();
        next.Block("new.org");
        live.Publish(next);

        // Expected: L1 RadixRuleSet.Publish atomically swaps generation so old.org becomes Unclear and new.org becomes Block.
        Assert.Equal(VerdictKind.Unclear, live.Evaluate("old.org"));
        Assert.Equal(VerdictKind.Block, live.Evaluate("new.org"));
    }

    // =========================================================================
    // 6. UrlPrefixRuleStore (M02-033 .. M02-040)
    // =========================================================================

    [Fact]
    public void M02_033_UrlPrefixRuleStore_ParentSubPathInheritsToSubdomainsHigh03()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("example.com/explicit-gallery/", ActionDirective.BlockConnection, intensityBucket: 40);

        bool matchedSub = store.TryEvaluate("cdn.example.com", "/explicit-gallery/img01.jpg", activeIntensity: 50, out var dirSub);
        bool matchedSafe = store.TryEvaluate("cdn.example.com", "/kosher-news/index.html", activeIntensity: 50, out _);

        // Expected: L1 UrlPrefixRuleStore inherits parent sub-path Block onto subdomains (HIGH-03) while leaving other paths unmatched.
        Assert.True(matchedSub);
        Assert.Equal(ActionDirective.BlockConnection, dirSub);
        Assert.False(matchedSafe);
    }

    [Fact]
    public void M02_034_UrlPrefixRuleStore_DeeperPathBlockOnParentBeatsShallowRootAllowOnSubdomain()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("m.example.org/", ActionDirective.Allow, intensityBucket: 80);
        store.AddRule("example.org/adult/", ActionDirective.BlockConnection, intensityBucket: 40);

        bool matched = store.TryEvaluate("m.example.org", "/adult/video.mp4", activeIntensity: 50, out var dir);

        // Expected: L1 UrlPrefixRuleStore weights pathDepth*1024 + hostDepth so parent /adult/ Block beats subdomain root Allow.
        Assert.True(matched);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Theory]
    [InlineData("/safe/../explicit/img.jpg")]
    [InlineData("/safe/%2e%2e/explicit/img.jpg")]
    [InlineData("/safe/%252e%252e/explicit/img.jpg")]
    [InlineData("/safe\\..\\explicit//img.jpg")]
    [InlineData("/./explicit///sub/img.jpg")]
    public void M02_035_UrlPrefixRuleStore_DefeatsPathTraversalEncodingAndDoubleSlashes(string evasionPath)
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("portal.org/explicit/", ActionDirective.BlockConnection, intensityBucket: 50);

        bool matched = store.TryEvaluate("portal.org", evasionPath, activeIntensity: 50, out var dir);

        // Expected: L1 UrlPrefixRuleStore iteratively decodes percent-encoding, normalizes backslashes/slashes, and resolves .. segments to Block.
        Assert.True(matched);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    [Theory]
    [InlineData("co.il")]
    [InlineData("ac.il")]
    [InlineData("gov.il")]
    [InlineData("co.uk")]
    [InlineData("com")]
    [InlineData("org")]
    public void M02_036_UrlPrefixRuleStore_RefusesRulesOnBarePublicSuffixes(string bareSuffix)
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule(bareSuffix, ActionDirective.BlockConnection, intensityBucket: 0);

        bool matchedChild = store.TryEvaluate($"news.{bareSuffix}", "/", activeIntensity: 100, out _);

        // Expected: L1 UrlPrefixRuleStore IsBarePublicSuffix rejects bare TLDs/2-label suffixes so rules cannot wipe out entire country zones.
        Assert.True(UrlPrefixRuleStore.IsBarePublicSuffix(bareSuffix.AsSpan()));
        Assert.False(matchedChild);
    }

    [Fact]
    public void M02_037_UrlPrefixRuleStore_GetMinRuleLabelDepthDistinguishesTwoLabelPublicSuffixes()
    {
        // Expected: L1 UrlPrefixRuleStore requires depth >= 3 for *.co.il and >= 2 for *.com.
        Assert.Equal(3, UrlPrefixRuleStore.GetMinRuleLabelDepth("news.co.il".AsSpan()));
        Assert.Equal(2, UrlPrefixRuleStore.GetMinRuleLabelDepth("news.com".AsSpan()));
    }

    [Fact]
    public void M02_038_UrlPrefixRuleStore_TryEvaluateUrlParsesFullHttpsUrlAndEnforcesDenyBiasOnTie()
    {
        using var store = new UrlPrefixRuleStore();
        store.AddRule("https://shop.org/promo/", ActionDirective.Allow, intensityBucket: 80);
        store.AddRule("https://shop.org/promo/", ActionDirective.BlockConnection, intensityBucket: 40);

        bool matched = store.TryEvaluateUrl("https://www.shop.org/promo/item?ref=1", activeIntensity: 50, out var dir);

        // Expected: L1 UrlPrefixRuleStore enforces Deny-Bias on equal-specificity tie (Block wins over Allow).
        Assert.True(matched);
        Assert.Equal(ActionDirective.BlockConnection, dir);
    }

    // =========================================================================
    // 7. UnifiedFastAccessGate (M02-039 .. M02-045)
    // =========================================================================

    [Fact]
    public void M02_039_UnifiedFastAccessGate_L1DnsBlockOverridesUrlPrefixAllowDns06()
    {
        using var disk = new ShardedDiskVerdictStore(Path.Combine(Path.GetTempPath(), $"magen_m02_g0_{Guid.NewGuid():N}"), maxDiskBytes: 0);
        using var rules = new RadixRuleSet();
        rules.Block("evil.org");
        using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        using var urlRules = new UrlPrefixRuleStore();
        urlRules.AddRule("evil.org/safe-looking/", ActionDirective.Allow, intensityBucket: 100);
        var rep = new SiteReputationStore();
        var gate = new UnifiedFastAccessGate(dns, disk, rep, urlRules);

        var decision = gate.EvaluateUrlFast("evil.org", "/safe-looking/page.html", activeIntensity: 50);

        // Expected: L1 UnifiedFastAccessGate enforces DNS-06 so L1 DNS Block strictly beats URL-prefix Allow.
        Assert.True(decision.IsResolved);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal("L1_DnsBlock", decision.SourceStage);
    }

    [Fact]
    public void M02_040_UnifiedFastAccessGate_PreservesSemanticQueryParamsAndStripsTrackingOnly()
    {
        string kTorah = UnifiedFastAccessGate.NormalizeUrlCacheKey("google.com", "/search?q=torah&utm_source=ads&fbclid=123#top", out bool dyn1);
        string kExplicit = UnifiedFastAccessGate.NormalizeUrlCacheKey("google.com", "/search?q=explicit", out bool dyn2);
        string kYtUpper = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?v=dQw4w9WgXcQ&gclid=xyz", out bool dyn3);
        string kYtLower = UnifiedFastAccessGate.NormalizeUrlCacheKey("youtube.com", "/watch?v=dqw4w9wgxcq", out _);

        // Expected: L1 UnifiedFastAccessGate strips tracking/fragment, preserves semantic query values (case-sensitive), and flags dynamic search paths.
        Assert.Equal("google.com/search?q=torah", kTorah);
        Assert.NotEqual(kTorah, kExplicit);
        Assert.NotEqual(kYtUpper, kYtLower);
        Assert.True(dyn1 && dyn2 && dyn3);
    }

    [Theory]
    [InlineData("/search", true)]
    [InlineData("/watch", true)]
    [InlineData("/s/results", true)]
    [InlineData("/api/v1/feed", true)]
    [InlineData("/static/app.js", false)]
    [InlineData("/settings/profile", false)]
    public void M02_041_UnifiedFastAccessGate_IsDynamicSearchPathRespectsSegmentBoundaries(string path, bool expected)
    {
        // Expected: L1 UnifiedFastAccessGate matches /s and /search without false-matching /static or /settings.
        Assert.Equal(expected, UnifiedFastAccessGate.IsDynamicSearchPath(path.AsSpan()));
    }

    [Fact]
    public void M02_042_UnifiedFastAccessGate_RecordFeedbackRoundTripsUrlCacheWithoutCrossQueryPoisoning()
    {
        using var disk = new ShardedDiskVerdictStore(Path.Combine(Path.GetTempPath(), $"magen_m02_g1_{Guid.NewGuid():N}"), maxDiskBytes: 0);
        using var rules = new RadixRuleSet();
        using var dns = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var rep = new SiteReputationStore();
        var gate = new UnifiedFastAccessGate(dns, disk, rep);

        gate.RecordVerdictFeedback("search.example.org", "/search?q=torah", ActionDirective.Allow, 50, ComputeCostTier.L4OnnxText, ContentVolatility.Volatile, 0.02);

        var hitTorah = gate.EvaluateUrlFast("search.example.org", "/search?q=torah&utm_medium=email", 50);
        var missOther = gate.EvaluateUrlFast("search.example.org", "/search?q=adult", 50);

        // Expected: L1 UnifiedFastAccessGate hits cached Allow for ?q=torah (ignoring utm_medium) and does NOT poison ?q=adult.
        Assert.True(hitTorah.IsResolved);
        Assert.Equal(ActionDirective.Allow, hitTorah.Directive);
        Assert.False(missOther.IsResolved);
    }

    // =========================================================================
    // 8. TrafficRouter & ReverseNatTable (M02-043 .. M02-054)
    // =========================================================================

    [Fact]
    public void M02_043_TrafficRouter_SelfPidAlwaysPassesThroughEvenOnQuicAndDns()
    {
        uint selfPid = (uint)Environment.ProcessId;
        var quicSelf = new FlowInfo(IPAddress.Loopback, 50000, IPAddress.Parse("1.1.1.1"), 443, FlowInfo.ProtoUdp, false, true, selfPid, false);
        var dnsSelf = new FlowInfo(IPAddress.Loopback, 50001, IPAddress.Parse("1.1.1.1"), 53, FlowInfo.ProtoUdp, false, true, selfPid, false);

        // Expected: L1 TrafficRouter excludes Magen's own PID (BUG-01) so self outbound DNS/MITM never loops.
        Assert.Equal(RouteAction.PassThrough, TrafficRouter.Route(in quicSelf));
        Assert.Equal(RouteAction.PassThrough, TrafficRouter.Route(in dnsSelf));
    }

    [Theory]
    [InlineData(FlowInfo.ProtoUdp, 443, 1234u, false, RouteAction.DropQuic)]
    [InlineData(FlowInfo.ProtoUdp, 53, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, 53, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, 853, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, 853, 1234u, false, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, 80, 1234u, false, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, 443, 1234u, false, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, 443, 0u, true, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, 443, 1234u, true, RouteAction.PassThrough)]
    [InlineData(FlowInfo.ProtoTcp, 22, 1234u, false, RouteAction.PassThrough)]
    [InlineData(FlowInfo.ProtoUdp, 123, 1234u, false, RouteAction.PassThrough)]
    public void M02_044_TrafficRouter_RouteDecisionMatrixAcrossProtocolsAndPorts(
        byte proto, ushort dstPort, uint pid, bool isHeadless, RouteAction expected)
    {
        // Guard against accidental collision with current test runner PID.
        uint effectivePid = pid != 0 && pid == (uint)Environment.ProcessId ? pid + 1 : pid;
        var flow = new FlowInfo(
            IPAddress.Parse("192.168.1.10"), 54321,
            IPAddress.Parse("93.184.216.34"), dstPort,
            proto, proto == FlowInfo.ProtoTcp, proto == FlowInfo.ProtoUdp, effectivePid, isHeadless);

        // Expected: L1 TrafficRouter routes QUIC->DropQuic, DNS/DoT->Sinkhole, GUI/unknown-PID web->MITM, non-web->PassThrough.
        Assert.Equal(expected, TrafficRouter.Route(in flow));
    }

    [Fact]
    public void M02_045_TrafficRouter_RouteWithTrustEnforcesPolicyDropTrustedBypassAndHeadlessInspection()
    {
        uint otherPid = (uint)Environment.ProcessId + 42;
        var guiHttps = new FlowInfo(IPAddress.Parse("10.0.0.2"), 50000, IPAddress.Parse("1.2.3.4"), 443, FlowInfo.ProtoTcp, true, false, otherPid, false);
        var headlessHttps = guiHttps with { IsHeadless = true };

        var (aBlocked, tBlocked) = TrafficRouter.RouteWithTrust(in guiHttps, new TrustDecision(TrafficTrust.PolicyBlocked, TrustAction.Block, "deny"));
        var (aSys, tSys) = TrafficRouter.RouteWithTrust(in guiHttps, TrustDecision.TrustedSystem("win-update"));
        var (aKnown, _) = TrafficRouter.RouteWithTrust(in guiHttps, new TrustDecision(TrafficTrust.KnownApplication, TrustAction.InspectMetadata, "known"));
        var (aHeadlessUntrusted, _) = TrafficRouter.RouteWithTrust(in headlessHttps, TrustDecision.FailSafeInspect("unknown"));

        // Expected: L1 RouteWithTrust drops PolicyBlocked, bypasses TrustedSystem, keeps KnownApplication and untrusted headless on MITM (INT-11).
        Assert.Equal(RouteAction.PolicyDrop, aBlocked);
        Assert.Equal(TrafficTrust.PolicyBlocked, tBlocked);
        Assert.Equal(RouteAction.PassThrough, aSys);
        Assert.Equal(TrafficTrust.TrustedSystem, tSys);
        Assert.Equal(RouteAction.RedirectToMitm, aKnown);
        Assert.Equal(RouteAction.RedirectToMitm, aHeadlessUntrusted);
    }

    [Fact]
    public void M02_046_ReverseNatTable_RecordResolvePortReuseAndInterfaceIndices()
    {
        using var nat = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), capacity: 100, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 1_000_000_000L;

        Assert.True(nat.Record(0x0A000002u, 51000, FlowInfo.ProtoTcp, 0x5DB8D822u, 443, t0, originalIfIdx: 7, originalSubIfIdx: 2));
        // Port reuse overwrites entry (BUG-04 AddOrUpdate)
        Assert.True(nat.Record(0x0A000002u, 51000, FlowInfo.ProtoTcp, 0x01010101u, 80, t0 + 10, originalIfIdx: 9, originalSubIfIdx: 3));

        bool found = nat.TryResolve(0x0A000002u, 51000, FlowInfo.ProtoTcp, t0 + 20, out var dstIp, out var dstPort, out var ifIdx, out var subIfIdx);

        // Expected: L1 ReverseNatTable updates existing tuple on ephemeral port reuse and restores exact IP/port/IfIdx/SubIfIdx.
        Assert.True(found);
        Assert.Equal(1, nat.Count);
        Assert.Equal(0x01010101u, dstIp);
        Assert.Equal((ushort)80, dstPort);
        Assert.Equal(9u, ifIdx);
        Assert.Equal(3u, subIfIdx);
    }

    [Fact]
    public void M02_047_ReverseNatTable_LruEvictionTtlExpiryAndExplicitRemove()
    {
        using var nat = new ReverseNatTable(ttl: TimeSpan.FromSeconds(10), capacity: 2, sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = 0L;

        nat.Record(1, 1001, 6, 10, 443, t0);
        nat.Record(1, 1002, 6, 20, 443, t0 + TimeSpan.FromSeconds(1).Ticks);
        // Touch 1001 so 1002 becomes LRU tail
        Assert.True(nat.TryResolve(1, 1001, 6, t0 + TimeSpan.FromSeconds(2).Ticks, out _, out _));
        // Insert 1003 -> evicts 1002
        nat.Record(1, 1003, 6, 30, 443, t0 + TimeSpan.FromSeconds(3).Ticks);

        bool has1002 = nat.TryResolve(1, 1002, 6, t0 + TimeSpan.FromSeconds(3).Ticks, out _, out _);
        Assert.True(nat.Remove(1, 1003, 6));
        int expired = nat.EvictExpired(t0 + TimeSpan.FromSeconds(30).Ticks);

        // Expected: L1 ReverseNatTable evicts LRU entry 1002, removes 1003 explicitly, and expires remaining 1001 past TTL.
        Assert.False(has1002);
        Assert.Equal(1, expired);
        Assert.Equal(0, nat.Count);
    }

    // =========================================================================
    // 9. PacketOps & PacketView (M02-048 .. M02-056)
    // =========================================================================

    [Fact]
    public void M02_048_PacketView_ParsesIpv4TcpAndIpv6UdpHeadersAccurately()
    {
        byte[] v4 = BuildIpv4TcpPacket(0xC0A8010Au, 54321, 0x08080808u, 443);
        var pv4 = new PacketView(v4);

        byte[] v6 = new byte[40 + 8];
        v6[0] = 0x60; // IPv6
        BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(4, 2), 8); // Payload length
        v6[6] = FlowInfo.ProtoUdp;
        BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(40, 2), 12345);
        BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(42, 2), 53);
        var pv6 = new PacketView(v6);

        // Expected: L1 PacketView parses IPv4 TCP and IPv6 UDP headers, versions, lengths, and big-endian ports.
        Assert.True(pv4.IsIPv4);
        Assert.True(pv4.IsTcp);
        Assert.Equal(20, pv4.HeaderLength);
        Assert.Equal(0xC0A8010Au, pv4.SourceIpv4HostOrder());
        Assert.Equal(0x08080808u, pv4.DestIpv4HostOrder());
        Assert.Equal((ushort)54321, pv4.SourcePort);
        Assert.Equal((ushort)443, pv4.DestPort);

        Assert.True(pv6.IsIPv6);
        Assert.True(pv6.IsUdp);
        Assert.Equal(40, pv6.HeaderLength);
        Assert.Equal((ushort)12345, pv6.SourcePort);
        Assert.Equal((ushort)53, pv6.DestPort);
    }

    [Fact]
    public void M02_049_PacketView_UpdateChecksumRfc1624MatchesFullRecomputation()
    {
        byte[] pkt = BuildIpv4TcpPacket(0x0A000001u, 40000, 0x0A000002u, 443);
        ushort oldCks = BinaryPrimitives.ReadUInt16BigEndian(pkt.AsSpan(10, 2));
        ushort oldWord = BinaryPrimitives.ReadUInt16BigEndian(pkt.AsSpan(18, 2));
        ushort newWord = 0x0009;
        ushort incremental = PacketView.UpdateChecksum(oldCks, oldWord, newWord);

        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(18, 2), newWord);
        PacketOps.RecalculateChecksums(pkt, 20);
        ushort recomputed = BinaryPrimitives.ReadUInt16BigEndian(pkt.AsSpan(10, 2));

        // Expected: L1 PacketView.UpdateChecksum RFC 1624 incremental update matches full RFC 791 recomputation exactly.
        Assert.Equal(recomputed, incremental);
    }

    [Fact]
    public void M02_050_PacketOps_OutboundNatAndInboundReverseNatPreserveValidTcpAndUdpChecksums()
    {
        byte[] tcpPkt = BuildIpv4TcpPacket(0xC0A8010Au, 52000, 0x5DB8D822u, 443);
        byte[] udpPkt = BuildIpv4UdpPacket(0xC0A8010Au, 53000, 0x01010101u, 53);
        var addr = new WindivertAddress { IfIdx = 5, SubIfIdx = 1 };

        Assert.True(PacketOps.ApplyOutboundNat(tcpPkt, Constants.MitmProxyPort, ref addr));
        Assert.True(PacketOps.IsTransportChecksumValid(tcpPkt));
        Assert.Equal(PacketOps.LoopbackIpBigEndian, BinaryPrimitives.ReadUInt32BigEndian(tcpPkt.AsSpan(16, 4)));
        Assert.Equal((ushort)Constants.MitmProxyPort, BinaryPrimitives.ReadUInt16BigEndian(tcpPkt.AsSpan(22, 2)));
        Assert.Equal(1u, addr.IfIdx);

        Assert.True(PacketOps.ApplyOutboundNat(udpPkt, Constants.DnsSinkholePort));
        Assert.True(PacketOps.IsTransportChecksumValid(udpPkt));

        // Simulate reply from loopback proxy and apply Inbound Reverse-NAT
        byte[] reply = BuildIpv4TcpPacket(PacketOps.LoopbackIpBigEndian, Constants.MitmProxyPort, 0xC0A8010Au, 52000);
        Assert.True(PacketOps.ApplyInboundReverseNat(reply, 0x5DB8D822u, 443, originalIfIdx: 5, originalSubIfIdx: 1, ref addr));

        // Expected: L1 PacketOps Outbound NAT + Inbound Reverse-NAT rewrite IP/port/IfIdx and keep RFC 791+793/768 checksums valid.
        Assert.True(PacketOps.IsTransportChecksumValid(reply));
        Assert.Equal(0x5DB8D822u, BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(12, 4)));
        Assert.Equal((ushort)443, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(20, 2)));
        Assert.Equal(5u, addr.IfIdx);
        Assert.Equal(1u, addr.SubIfIdx);
    }

    [Fact]
    public void M02_051_PacketOps_RejectsIpv4NonFirstFragmentsAndMoreFragmentsFromNat()
    {
        // FragmentOffset = 8 (64 bytes), MF = 0
        byte[] nonFirst = BuildIpv4TcpPacket(0x0A000001u, 1234, 0x0A000002u, 443, flagsFrag: 0x0008);
        // First fragment with MF = 1 (0x2000), FragmentOffset = 0
        byte[] firstMf = BuildIpv4TcpPacket(0x0A000001u, 1234, 0x0A000002u, 443, flagsFrag: 0x2000);

        // Expected: L1 PacketOps detects IPv4 non-first fragment and rejects both non-first and MF=1 fragments from NAT rewrite (BUG-08 / INT-10).
        Assert.True(PacketOps.IsIpv4NonFirstFragment(nonFirst));
        Assert.False(PacketOps.IsIpv4WithTransport(nonFirst));
        Assert.False(PacketOps.ApplyOutboundNat(nonFirst, 8080));
        Assert.False(PacketOps.ApplyOutboundNat(firstMf, 8080));
        Assert.False(PacketOps.ApplyInboundReverseNat(firstMf, 0x01010101u, 443));
    }

    [Fact]
    public void M02_052_PacketOps_Ipv6ExtensionHeaderWalkAndNonFirstFragmentRejection()
    {
        // IPv6 (40B) + Hop-by-Hop (8B, next=44) + Fragment(8B, offset=0, next=6) + TCP (20B) = 76B
        byte[] v6Valid = new byte[76];
        v6Valid[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(v6Valid.AsSpan(4, 2), 36);
        v6Valid[6] = 0; // Hop-by-Hop
        v6Valid[40] = 44; // Next = Fragment
        v6Valid[41] = 0;  // Len = (0+1)*8 = 8
        v6Valid[48] = FlowInfo.ProtoTcp; // Next = TCP
        v6Valid[50] = 0x00; v6Valid[51] = 0x00; // Fragment offset = 0

        // Clone and set non-zero fragment offset (INT-09)
        byte[] v6NonFirst = (byte[])v6Valid.Clone();
        v6NonFirst[50] = 0x00; v6NonFirst[51] = 0x08; // offset = 1

        bool okValid = PacketOps.TryGetIpv6Transport(v6Valid, out var proto, out var off);
        bool okNonFirst = PacketOps.TryGetIpv6Transport(v6NonFirst, out _, out _);

        // Expected: L1 PacketOps walks valid IPv6 extension headers to TCP at offset 56 and rejects non-first IPv6 fragment.
        Assert.True(okValid);
        Assert.Equal(FlowInfo.ProtoTcp, proto);
        Assert.Equal(56, off);
        Assert.False(okNonFirst);
    }

    [Fact]
    public void M02_053_PacketOps_IsTransportChecksumValidDetectsSingleBitCorruption()
    {
        byte[] pkt = BuildIpv4TcpPacket(0x0A000001u, 55555, 0x0A000002u, 443);
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));

        pkt[^1] ^= 0x01; // Flip 1 bit in TCP payload

        // Expected: L1 PacketOps.IsTransportChecksumValid detects 1-bit payload corruption.
        Assert.False(PacketOps.IsTransportChecksumValid(pkt));
    }

    // =========================================================================
    // 10. SniExtractor (M02-054 .. M02-065)
    // =========================================================================

    [Theory]
    [InlineData("example.com")]
    [InlineData("sub.domain.co.il")]
    [InlineData("a-b-c.test-123.org")]
    public void M02_054_SniExtractor_ExtractsValidHostnameFromTlsClientHello(string hostname)
    {
        byte[] sniData = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes(hostname)));
        byte[] ch = BuildClientHelloWithExtensions((0x0000, sniData));

        bool ok = SniExtractor.TryExtractSniStrict(ch, out var sni, out var malformed);

        // Expected: L1 SniExtractor extracts exact hostname with isMalformed=false.
        Assert.True(ok);
        Assert.False(malformed);
        Assert.Equal(hostname, sni);
        Assert.Equal(hostname, SniExtractor.ExtractSni(ch));
    }

    [Fact]
    public void M02_055_SniExtractor_HandlesGreaseExtensionsAroundSni()
    {
        byte[] sniData = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("grease-safe.example.org")));
        byte[] ch = BuildClientHelloWithExtensions(
            (0x0A0A, [0x00]),          // GREASE before SNI
            (0x0000, sniData),         // SNI
            (0x2A2A, [0x01, 0x02]));   // GREASE after SNI

        bool ok = SniExtractor.TryExtractSniStrict(ch, out var sni, out var malformed);

        // Expected: L1 SniExtractor skips GREASE extensions cleanly and extracts exact SNI.
        Assert.True(ok);
        Assert.False(malformed);
        Assert.Equal("grease-safe.example.org", sni);
    }

    [Fact]
    public void M02_056_SniExtractor_ReassemblesMultiRecordFragmentedClientHello()
    {
        byte[] sniData = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("fragmented-pq.example.com")));
        byte[] full = BuildClientHelloWithExtensions((0x0000, sniData));
        // Split the single TLS record payload (after 5-byte header) into 2 TLS handshake records!
        ReadOnlySpan<byte> payload = full.AsSpan(5);
        int split = 45; // >= 43B in first record, rest in second record

        using var frag = new MemoryStream();
        // Record 1
        frag.Write([0x16, 0x03, 0x01]);
        Span<byte> len1 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len1, (ushort)split);
        frag.Write(len1);
        frag.Write(payload[..split]);
        // Record 2
        int rem = payload.Length - split;
        frag.Write([0x16, 0x03, 0x01]);
        Span<byte> len2 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len2, (ushort)rem);
        frag.Write(len2);
        frag.Write(payload[split..]);

        bool ok = SniExtractor.TryExtractSniStrict(frag.ToArray(), out var sni, out var malformed);

        // Expected: L1 SniExtractor reassembles multi-record fragmented ClientHello in single pass (MITM-07) and extracts SNI.
        Assert.True(ok);
        Assert.False(malformed);
        Assert.Equal("fragmented-pq.example.com", sni);
    }

    [Fact]
    public void M02_057_SniExtractor_ValidClientHelloWithoutExtensionsReturnsNullNotMalformed()
    {
        byte[] chNoExt = BuildClientHelloWithExtensions();

        bool ok = SniExtractor.TryExtractSniStrict(chNoExt, out var sni, out var malformed);

        // Expected: L1 SniExtractor returns true, sni=null, isMalformed=false for valid TLS ClientHello with no SNI extension.
        Assert.True(ok);
        Assert.Null(sni);
        Assert.False(malformed);
    }

    [Fact]
    public void M02_058_SniExtractor_RejectsPlaintextHttpTrafficAsMalformed()
    {
        byte[] http = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n");

        bool ok = SniExtractor.TryExtractSniStrict(http, out var sni, out var malformed);

        // Expected: L1 SniExtractor rejects plaintext HTTP (first byte != 0x16) as malformed with null SNI.
        Assert.False(ok);
        Assert.True(malformed);
        Assert.Null(sni);
    }

    [Fact]
    public void M02_059_SniExtractor_RejectsNullByteInjectionInsideHostname()
    {
        byte[] badHost = Encoding.ASCII.GetBytes("safe.com\0evil.com");
        byte[] ch = BuildClientHelloWithExtensions((0x0000, BuildSniExtensionPayload((0x00, badHost))));

        bool ok = SniExtractor.TryExtractSniStrict(ch, out var sni, out var malformed);

        // Expected: L1 SniExtractor rejects NUL-byte hostname smuggling fail-closed (isMalformed=true).
        Assert.False(ok);
        Assert.True(malformed);
        Assert.Null(sni);
    }

    [Theory]
    [InlineData("1.2.3.4")]
    [InlineData("127.0.0.1")]
    [InlineData("2001:db8::1")]
    [InlineData("-leading-hyphen.com")]
    [InlineData("trailing-dot.com.")]
    [InlineData("double..dot.com")]
    public void M02_060_SniExtractor_RejectsLiteralIpsAndInvalidDnsLabelsPerRfc6066(string badHost)
    {
        byte[] ch = BuildClientHelloWithExtensions((0x0000, BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes(badHost)))));

        bool ok = SniExtractor.TryExtractSniStrict(ch, out var sni, out var malformed);

        // Expected: L1 SniExtractor rejects literal IPv4/IPv6 addresses and invalid DNS label syntax per RFC 6066 §3.
        Assert.False(ok);
        Assert.True(malformed);
        Assert.Null(sni);
    }

    [Fact]
    public void M02_061_SniExtractor_RejectsDuplicateSniExtensionAndDuplicateHostNameSpoofing()
    {
        byte[] sni1 = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("safe.org")));
        byte[] sni2 = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("evil.org")));
        byte[] dupExt = BuildClientHelloWithExtensions((0x0000, sni1), (0x0000, sni2));

        byte[] dupEntryPayload = BuildSniExtensionPayload(
            (0x00, Encoding.ASCII.GetBytes("safe.org")),
            (0x00, Encoding.ASCII.GetBytes("evil.org")));
        byte[] dupEntry = BuildClientHelloWithExtensions((0x0000, dupEntryPayload));

        // Expected: L1 SniExtractor rejects both duplicate 0x0000 extensions and duplicate 0x00 host_name entries (RFC 6066 §3).
        Assert.False(SniExtractor.TryExtractSniStrict(dupExt, out _, out var m1));
        Assert.True(m1);
        Assert.False(SniExtractor.TryExtractSniStrict(dupEntry, out _, out var m2));
        Assert.True(m2);
    }

    [Fact]
    public void M02_062_SniExtractor_RejectsOversizedRecordLengthTruncatedAndInvalidVersion()
    {
        byte[] oversized = BuildClientHelloWithExtensions((0x0000, BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("a.com")))));
        BinaryPrimitives.WriteUInt16BigEndian(oversized.AsSpan(3, 2), 20_000); // > 16384 max TLS record

        byte[] badVersion = BuildClientHelloWithExtensions((0x0000, BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("a.com")))));
        badVersion[1] = 0x03;
        badVersion[2] = 0x05; // > 0x0304

        byte[] truncated = new byte[20];
        truncated[0] = 0x16;

        // Expected: L1 SniExtractor rejects oversized TLS record (>16KB), invalid version, and truncated buffers as malformed.
        Assert.False(SniExtractor.TryExtractSniStrict(oversized, out _, out var mOver));
        Assert.True(mOver);
        Assert.False(SniExtractor.TryExtractSniStrict(badVersion, out _, out var mVer));
        Assert.True(mVer);
        Assert.False(SniExtractor.TryExtractSniStrict(truncated, out _, out var mTrunc));
        Assert.True(mTrunc);
    }

    [Fact]
    public void M02_063_PacketOps_Ipv6RejectsExcessiveExtensionHeaderChainDosGuardInt09()
    {
        // 18 chained Hop-by-Hop / Destination Options headers (exceeds >16 INT-09 DoS bound) + 20B TCP
        const int extCount = 18;
        int payloadLen = extCount * 8 + 20;
        byte[] pkt = new byte[40 + payloadLen];
        pkt[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), (ushort)payloadLen);
        pkt[6] = 60; // Destination Options
        for (int i = 0; i < extCount; i++)
        {
            int off = 40 + i * 8;
            pkt[off] = (i == extCount - 1) ? FlowInfo.ProtoTcp : (byte)60;
            pkt[off + 1] = 0; // 8 bytes
        }

        // Expected: L1 PacketOps rejects IPv6 packets with >16 chained extension headers to prevent DoS (INT-09).
        Assert.False(PacketOps.IsIpv6WithTransport(pkt));
        Assert.False(PacketOps.TryGetIpv6Transport(pkt, out _, out _));
    }

    [Fact]
    public void M02_064_SniExtractor_RejectsTrailingGarbageInsideServerNameList()
    {
        byte[] host = Encoding.ASCII.GetBytes("clean.example.org");
        byte[] validPayload = BuildSniExtensionPayload((0x00, host));
        // Append 2 trailing garbage bytes inside SNI extension without updating listLen
        byte[] tamperedPayload = new byte[validPayload.Length + 2];
        validPayload.CopyTo(tamperedPayload, 0);
        tamperedPayload[^2] = 0xDE;
        tamperedPayload[^1] = 0xAD;

        byte[] ch = BuildClientHelloWithExtensions((0x0000, tamperedPayload));
        bool ok = SniExtractor.TryExtractSniStrict(ch, out var sni, out var malformed);

        // Expected: L1 SniExtractor rejects trailing garbage inside server_name_list (listLen != extLen - 2) as malformed.
        Assert.False(ok);
        Assert.True(malformed);
        Assert.Null(sni);
    }

    // =========================================================================
    // 11. Red-Team Hardening & Protocol Blind-Spot Coverage (M02-065 .. M02-072)
    // =========================================================================

    [Fact]
    public async Task M02_065_DnsSinkholeResponder_CnameCloakingWithCompressedPointerChainDetected()
    {
        using var rules = new RadixRuleSet();
        rules.Block("cloaked-evil.bad.org");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions());
        await using var responder = new DnsSinkholeResponder(engine, opts);

        // Build DNS response with 2 CNAME answers where Answer 2 compresses its suffix using a pointer into Answer 1's RDATA.
        using var ms = new MemoryStream();
        ms.Write([0x22, 0x33, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]); // QD=1, AN=2
        ms.Write(EncodeWireName("shop.clean.org"));
        ms.Write([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Answer 1: shop.clean.org CNAME hop1.cloaked-evil.bad.org
        ms.Write([0xC0, 0x0C]);
        ms.Write([0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        byte[] hop1 = EncodeWireName("hop1.cloaked-evil.bad.org");
        Span<byte> len1 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len1, (ushort)hop1.Length);
        ms.Write(len1);
        int hop1Offset = (int)ms.Position;
        ms.Write(hop1);

        // Answer 2: hop1... CNAME sub2.<ptr to cloaked-evil.bad.org inside Answer 1>
        int parentSuffixOffset = hop1Offset + 5; // skip [4,'h','o','p','1'] -> points to "cloaked-evil.bad.org"
        ms.WriteByte((byte)(0xC0 | ((hop1Offset >> 8) & 0x3F)));
        ms.WriteByte((byte)(hop1Offset & 0xFF));
        ms.Write([0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        byte[] rdata2 = [4, (byte)'s', (byte)'u', (byte)'b', (byte)'2', (byte)(0xC0 | ((parentSuffixOffset >> 8) & 0x3F)), (byte)(parentSuffixOffset & 0xFF)];
        Span<byte> len2 = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(len2, (ushort)rdata2.Length);
        ms.Write(len2);
        ms.Write(rdata2);

        byte[] pkt = ms.ToArray();
        var cnames = DnsSinkholeResponder.ExtractAnswerCnames(pkt);
        bool blocked = responder.HasBlockedCnameTarget(pkt, out var blockedTarget);

        // Expected: L1 DnsSinkholeResponder decompresses cross-RR CNAME pointers and flags cloaked blocked domain.
        Assert.Equal(2, cnames.Count);
        Assert.Equal("sub2.cloaked-evil.bad.org", cnames[1]);
        Assert.True(blocked);
        Assert.Equal("hop1.cloaked-evil.bad.org", blockedTarget);
    }

    [Fact]
    public void M02_066_DnsSinkholeResponder_MutualCompressionCycleAndOutOfBoundsPointerRejected()
    {
        // Packet 1: Out-of-bounds compression pointer (0xC0 0xFF) in CNAME RDATA
        using var msOob = new MemoryStream();
        msOob.Write([0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        msOob.Write(EncodeWireName("oob.test"));
        msOob.Write([0x00, 0x01, 0x00, 0x01]);
        msOob.Write([0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0xFF]);

        // Packet 2: 2-hop mutual compression cycle (offset A -> offset B -> offset A)
        using var msCycle = new MemoryStream();
        msCycle.Write([0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        msCycle.Write(EncodeWireName("cycle.test"));
        msCycle.Write([0x00, 0x01, 0x00, 0x01]);
        msCycle.Write([0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        int offA = (int)msCycle.Position;
        int offB = offA + 2;
        msCycle.WriteByte((byte)(0xC0 | ((offB >> 8) & 0x3F)));
        msCycle.WriteByte((byte)(offB & 0xFF));
        msCycle.WriteByte((byte)(0xC0 | ((offA >> 8) & 0x3F)));
        msCycle.WriteByte((byte)(offA & 0xFF));

        // Expected: L1 DnsSinkholeResponder safely rejects out-of-bounds pointers and 2-hop compression cycles without throwing or hanging.
        Assert.Empty(DnsSinkholeResponder.ExtractAnswerCnames(msOob.ToArray()));
        Assert.Empty(DnsSinkholeResponder.ExtractAnswerCnames(msCycle.ToArray()));
    }

    [Theory]
    [InlineData(FlowInfo.ProtoUdp, 443, RouteAction.DropQuic)]
    [InlineData(FlowInfo.ProtoUdp, 853, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, 853, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoUdp, 53, RouteAction.RedirectToDnsSinkhole)]
    [InlineData(FlowInfo.ProtoTcp, 53, RouteAction.RedirectToDnsSinkhole)]
    public void M02_067_TrafficRouter_RouteWithTrust_QuicDoQDoTNeverBypassEvenForHeadlessOrKnownApp(
        byte proto, ushort dstPort, RouteAction expected)
    {
        uint otherPid = (uint)Environment.ProcessId + 77;
        var headlessFlow = new FlowInfo(
            IPAddress.Parse("10.0.0.5"), 51234,
            IPAddress.Parse("1.1.1.1"), dstPort,
            proto, proto == FlowInfo.ProtoTcp, proto == FlowInfo.ProtoUdp,
            otherPid, IsHeadless: true);

        var knownApp = new TrustDecision(TrafficTrust.KnownApplication, TrustAction.InspectMetadata, "known-browser");
        var trustedSys = TrustDecision.TrustedSystem("sys");

        var (actKnown, _) = TrafficRouter.RouteWithTrust(in headlessFlow, in knownApp);
        var (actSys, _) = TrafficRouter.RouteWithTrust(in headlessFlow, in trustedSys);

        // Expected: L1 TrafficRouter.RouteWithTrust enforces QUIC drop and DoQ/DoT/DNS sinkhole redirection even for headless/known/system flows.
        Assert.Equal(expected, actKnown);
        Assert.Equal(expected, actSys);
    }

    [Fact]
    public void M02_068_SniExtractor_ReassemblesThreeRecordFragmentedPostQuantumClientHelloOver2KB()
    {
        // Simulate Chrome/Edge Post-Quantum X25519MLKEM768 ClientHello (>2.4 KB key_share before SNI) split across 3 TLS records.
        byte[] pqKeyShare = new byte[2400];
        pqKeyShare[0] = 0x11;
        pqKeyShare[^1] = 0x22;
        byte[] sniData = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("pq-three-frag.example.org")));
        byte[] full = BuildClientHelloWithExtensions((0x0033, pqKeyShare), (0x0000, sniData));

        ReadOnlySpan<byte> payload = full.AsSpan(5);
        int s1 = 900;
        int s2 = 1800;

        using var frag = new MemoryStream();
        void WriteRecord(ReadOnlySpan<byte> slice)
        {
            frag.Write([0x16, 0x03, 0x01]);
            Span<byte> lb = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lb, (ushort)slice.Length);
            frag.Write(lb);
            frag.Write(slice);
        }
        WriteRecord(payload[..s1]);
        WriteRecord(payload[s1..s2]);
        WriteRecord(payload[s2..]);

        bool ok = SniExtractor.TryExtractSniStrict(frag.ToArray(), out var sni, out var malformed);

        // Expected: L1 SniExtractor reassembles 3-record >2.4 KB Post-Quantum ClientHello and extracts exact SNI.
        Assert.True(ok);
        Assert.False(malformed);
        Assert.Equal("pq-three-frag.example.org", sni);
    }

    [Fact]
    public void M02_069_SniExtractor_RejectsServerHelloHandshakeTypeAndZeroLengthContinuationFragment()
    {
        byte[] sniData = BuildSniExtensionPayload((0x00, Encoding.ASCII.GetBytes("server.example.org")));
        byte[] serverHello = BuildClientHelloWithExtensions((0x0000, sniData));
        serverHello[5] = 0x02; // ServerHello instead of ClientHello

        byte[] full = BuildClientHelloWithExtensions((0x0000, sniData));
        ReadOnlySpan<byte> payload = full.AsSpan(5);
        using var badFrag = new MemoryStream();
        badFrag.Write([0x16, 0x03, 0x01, 0x00, 45]);
        badFrag.Write(payload[..45]);
        badFrag.Write([0x16, 0x03, 0x01, 0x00, 0x00]); // Zero-length continuation record -> malformed

        // Expected: L1 SniExtractor fails closed on non-ClientHello handshake types and zero-length TLS continuation fragments.
        Assert.False(SniExtractor.TryExtractSniStrict(serverHello, out _, out var mSh));
        Assert.True(mSh);
        Assert.False(SniExtractor.TryExtractSniStrict(badFrag.ToArray(), out _, out var mFrag));
        Assert.True(mFrag);
    }

    [Fact]
    public void M02_070_PacketOps_DetectsIpv4HeaderTamperUdpPayloadTamperAndHandlesIpOptionsIhl24()
    {
        byte[] tcpPkt = BuildIpv4TcpPacket(0x0A000001u, 44444, 0x0A000002u, 443);
        byte[] hdrTampered = (byte[])tcpPkt.Clone();
        hdrTampered[8] ^= 0x01; // Flip 1 bit in IPv4 TTL without updating IP header checksum

        byte[] udpPkt = BuildIpv4UdpPacket(0x0A000001u, 53001, 0x01010101u, 53);
        Assert.True(PacketOps.IsTransportChecksumValid(udpPkt));
        udpPkt[^1] ^= 0x01; // Flip 1 bit in UDP payload

        // Build IPv4 TCP packet with IHL=6 (24-byte IPv4 header with 4-byte NOP options)
        byte[] payload = Encoding.ASCII.GetBytes("OPTS");
        int totalLen = 24 + 20 + payload.Length;
        byte[] optPkt = new byte[totalLen];
        optPkt[0] = 0x46; // IPv4, IHL=6 (24 bytes)
        BinaryPrimitives.WriteUInt16BigEndian(optPkt.AsSpan(2, 2), (ushort)totalLen);
        optPkt[8] = 64;
        optPkt[9] = FlowInfo.ProtoTcp;
        BinaryPrimitives.WriteUInt32BigEndian(optPkt.AsSpan(12, 4), 0xC0A80101u);
        BinaryPrimitives.WriteUInt32BigEndian(optPkt.AsSpan(16, 4), 0x08080808u);
        optPkt[20] = 0x01; optPkt[21] = 0x01; optPkt[22] = 0x01; optPkt[23] = 0x01; // NOP options
        BinaryPrimitives.WriteUInt16BigEndian(optPkt.AsSpan(24, 2), 50000);
        BinaryPrimitives.WriteUInt16BigEndian(optPkt.AsSpan(26, 2), 443);
        optPkt[36] = 0x50;
        payload.CopyTo(optPkt, 44);
        PacketOps.RecalculateChecksums(optPkt, 24);

        // Expected: L1 PacketOps detects IPv4 header and UDP payload tampering, and validates IHL=24 IP-options packets.
        Assert.False(PacketOps.IsTransportChecksumValid(hdrTampered));
        Assert.False(PacketOps.IsTransportChecksumValid(udpPkt));
        Assert.True(PacketOps.IsTransportChecksumValid(optPkt));
    }

    [Fact]
    public void M02_071_PacketOps_RejectsInvalidTcpDataOffsetAndTruncatedUdpLengthInt17()
    {
        byte[] badTcp = BuildIpv4TcpPacket(0x0A000001u, 12345, 0x0A000002u, 443);
        badTcp[32] = 0x30; // DataOffset = 3 (12 bytes < 20 min TCP header)

        byte[] badUdpShort = BuildIpv4UdpPacket(0x0A000001u, 12345, 0x01010101u, 53);
        BinaryPrimitives.WriteUInt16BigEndian(badUdpShort.AsSpan(24, 2), 4); // udpLen=4 (< 8 min)

        byte[] badUdpOver = BuildIpv4UdpPacket(0x0A000001u, 12345, 0x01010101u, 53);
        BinaryPrimitives.WriteUInt16BigEndian(badUdpOver.AsSpan(24, 2), 500); // udpLen > segLen

        // Expected: L1 PacketOps rejects malformed TCP DataOffset and out-of-bounds UDP length (INT-17).
        Assert.False(PacketOps.IsIpv4WithTransport(badTcp));
        Assert.False(PacketOps.ApplyOutboundNat(badTcp, 8080));
        Assert.False(PacketOps.IsIpv4WithTransport(badUdpShort));
        Assert.False(PacketOps.IsIpv4WithTransport(badUdpOver));
    }

    [Fact]
    public void M02_072_CategorizedDomainIndex_MultiTenantCloudSuffixIsolatesTenantAndPropagatesOnlyDualUse()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("github.io", DnsCategory.GlobalClean | DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("evil-tenant.github.io", DnsCategory.Adult),
        ]);
        var provider = new CategorizedDnsIndexProvider();
        provider.Swap(idx);

        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, categorizedIndex: provider);

        var evil = engine.EvaluateDetailed("evil-tenant.github.io", activeIntensityOverride: 50);
        var clean = engine.EvaluateDetailed("clean-tenant.github.io", activeIntensityOverride: 50);

        // Expected: L1 CategorizedDomainIndex blocks evil-tenant.github.io while clean-tenant.github.io inherits ONLY DualUseRequireDeepInspect (Unclear, never blanket Allow).
        Assert.Equal(VerdictKind.Block, evil.Verdict);
        Assert.Equal(DnsCategory.Adult, evil.Categories);
        Assert.Equal(VerdictKind.Unclear, clean.Verdict);
        Assert.Equal(DnsCategory.DualUseRequireDeepInspect, clean.Categories);
    }
}
