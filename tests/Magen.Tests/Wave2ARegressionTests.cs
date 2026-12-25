namespace Magen.Tests;

using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 2.3 Wave-2A Regression Tests verifying Hunter 1A + 1B fixes and
/// Cross-Stage Prior Propagation (StageSignalContext + PipelinePriorFusion).
/// </summary>
public sealed class Wave2ARegressionTests
{
    [Fact]
    public void Bug03_1A_FwpmFilter0_Size_Is_Exact_200_Bytes_On_X64()
    {
        if (IntPtr.Size == 8)
        {
            Assert.Equal(200, Marshal.SizeOf<WfpNative.FWPM_FILTER0>());
            Assert.Equal(16, Marshal.SizeOf<WfpNative.FWPM_FILTER0_CONTEXT_UNION>());
        }
    }

    [Fact]
    public void Bug01_1A_SelfPid_Always_Bypasses_DnsSinkhole_And_Mitm()
    {
        uint selfPid = (uint)Environment.ProcessId;
        var dnsFlow = new FlowInfo(
            SourceIp: 0xC0A80132u, SourcePort: 54000,
            DestIp: 0x01010101u, DestPort: 53,
            Protocol: FlowInfo.ProtoUdp, IsTcp: false, IsUdp: true,
            ProcessId: selfPid, IsHeadless: false);

        var httpsFlow = new FlowInfo(
            SourceIp: 0xC0A80132u, SourcePort: 54001,
            DestIp: 0x5DB8D822u, DestPort: 443,
            Protocol: FlowInfo.ProtoTcp, IsTcp: true, IsUdp: false,
            ProcessId: selfPid, IsHeadless: false);

        Assert.Equal(RouteAction.PassThrough, TrafficRouter.Route(in dnsFlow));
        Assert.Equal(RouteAction.PassThrough, TrafficRouter.Route(in httpsFlow));

        var untrusted = TrustDecision.FailSafeInspect("test");
        var (dnsAction, _) = TrafficRouter.RouteWithTrust(in dnsFlow, in untrusted);
        var (httpsAction, _) = TrafficRouter.RouteWithTrust(in httpsFlow, in untrusted);
        Assert.Equal(RouteAction.PassThrough, dnsAction);
        Assert.Equal(RouteAction.PassThrough, httpsAction);
    }

    [Fact]
    public void Bug04_1A_ReverseNatTable_Overwrites_Reused_Ephemeral_Port_Within_Ttl()
    {
        using var table = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), capacity: 128);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        Assert.True(table.Record(0xC0A80132u, 51234, FlowInfo.ProtoUdp, 0x08080808u, 53, t0));
        // 2 seconds later, same ephemeral port queries secondary DNS 1.1.1.1:53
        long t1 = t0 + TimeSpan.FromSeconds(2).Ticks;
        Assert.True(table.Record(0xC0A80132u, 51234, FlowInfo.ProtoUdp, 0x01010101u, 53, t1));

        Assert.True(table.TryResolve(0xC0A80132u, 51234, FlowInfo.ProtoUdp, t1 + 100, out var dstIp, out var dstPort));
        Assert.Equal(0x01010101u, dstIp);
        Assert.Equal((ushort)53, dstPort);
    }

    [Fact]
    public void Bug02_And_Bug08_1A_LoopbackNat_Flags_And_Ipv4Fragment_Safety()
    {
        // Minimal 40-byte IPv4+TCP packet
        var pkt = new byte[40];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[2] = 0x00; pkt[3] = 40; // Total length = 40
        pkt[9] = 6; // TCP
        pkt[12] = 192; pkt[13] = 168; pkt[14] = 1; pkt[15] = 50;
        pkt[16] = 93; pkt[17] = 184; pkt[18] = 216; pkt[19] = 34;
        pkt[20] = 0xD4; pkt[21] = 0x31; // SrcPort
        pkt[22] = 0x01; pkt[23] = 0xBB; // DstPort 443
        pkt[32] = 0x50; // TCP data offset = 20

        var addr = default(WindivertAddress);
        addr.SetOutbound(true);
        addr.SetLoopback(false);
        addr.IfIdx = 12;

        Assert.True(PacketOps.ApplyOutboundNat(pkt, Constants.MitmProxyPort, ref addr));
        Assert.True(addr.Outbound);
        Assert.True(addr.Loopback);
        Assert.Equal(1u, addr.IfIdx);

        // Non-first fragment (FragmentOffset > 0): must NOT be treated as L4 transport packet
        var frag = (byte[])pkt.Clone();
        frag[6] = 0x00; frag[7] = 0x10; // FragmentOffset = 16 * 8 = 128
        Assert.True(PacketOps.IsIpv4NonFirstFragment(frag));
        Assert.False(PacketOps.IsIpv4WithTransport(frag));
        Assert.False(PacketOps.ApplyOutboundNat(frag, Constants.MitmProxyPort));
    }

    [Fact]
    public void PriorFusion_FastExitAllow_FastExitBlock_And_GrayBand_ThresholdShifting()
    {
        // 1. Clean L1+L2+L3 -> Fast-Exit Allow (never invokes L4 AI).
        // Under Magen 3.3 P0 anti-double-counting, FuseLogOdds shifts EffectiveThreshold strictly by PolicySensitivity.
        var cleanCtx = new StageSignalContext(
            domainReputationPrior: StageSignalContext.TrustedDomainPrior,
            l2TextRiskScore: 0.05,
            l3VisualHeuristicScore: 0.04,
            policySensitivity: 0.25,
            hasL2Signal: true,
            hasL3Signal: true);
        var cleanRes = PipelinePriorFusion.FuseLogOdds(in cleanCtx);
        Assert.Equal(PriorFusionDecision.FastExitAllow, cleanRes.Decision);
        Assert.True(cleanRes.EffectiveThreshold > cleanRes.BaseThreshold);

        var neutralCleanCtx = cleanCtx with { PolicySensitivity = 0.50 };
        var neutralCleanRes = PipelinePriorFusion.FuseLogOdds(in neutralCleanCtx);
        Assert.Equal(PriorFusionDecision.FastExitAllow, neutralCleanRes.Decision);
        Assert.Equal(neutralCleanRes.BaseThreshold, neutralCleanRes.EffectiveThreshold, precision: 6);

        // 2. Strong L1+L2+L3 risk -> Fast-Exit Block (never invokes L4 AI)
        var riskyCtx = new StageSignalContext(
            domainReputationPrior: StageSignalContext.RiskyDomainPrior,
            l2TextRiskScore: 0.92,
            l3VisualHeuristicScore: 0.88,
            policySensitivity: 0.70,
            hasL2Signal: true,
            hasL3Signal: true);
        var riskyRes = PipelinePriorFusion.FuseLogOdds(in riskyCtx);
        Assert.Equal(PriorFusionDecision.FastExitBlock, riskyRes.Decision);
        Assert.True(riskyRes.EffectiveThreshold < riskyRes.BaseThreshold);

        // 3. Hard-block domain prior -> deterministic Fast-Exit Block
        var hardBlockCtx = StageSignalContext.Neutral().WithDomainPrior(StageSignalContext.HardBlockDomainPrior);
        Assert.Equal(PriorFusionDecision.FastExitBlock, PipelinePriorFusion.FuseLogOdds(in hardBlockCtx).Decision);

        // 4. Genuine Gray Band -> EscalateGrayBand with dynamic threshold shifting
        var grayTrusted = new StageSignalContext(
            domainReputationPrior: StageSignalContext.TrustedDomainPrior,
            l2TextRiskScore: 0.65,
            l3VisualHeuristicScore: 0.55,
            policySensitivity: 0.50,
            hasL2Signal: true,
            hasL3Signal: true);
        var grayRisky = new StageSignalContext(
            domainReputationPrior: StageSignalContext.RiskyDomainPrior,
            l2TextRiskScore: 0.45,
            l3VisualHeuristicScore: 0.45,
            policySensitivity: 0.50,
            hasL2Signal: true,
            hasL3Signal: true);

        double tTrusted = PipelinePriorFusion.ComputeEffectiveThreshold(0.70, in grayTrusted);
        double tRisky = PipelinePriorFusion.ComputeEffectiveThreshold(0.70, in grayRisky);
        Assert.True(tRisky < tTrusted, $"Expected risky threshold ({tRisky}) < trusted threshold ({tTrusted})");

        var grayRes = PipelinePriorFusion.FuseLogOdds(in grayRisky, baseBlockThreshold: 0.80, baseAllowThreshold: 0.15);
        Assert.True(grayRes.Decision is PriorFusionDecision.EscalateGrayBand or PriorFusionDecision.FastExitBlock);
    }

    [Fact]
    public void Bug08_1B_DomTreeSurgicalFilter_Preserves_Script_Style_And_Comments()
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(85.0); // HarediMehadrin: PlaceholderReplace / Remove

        const string html =
            "<html><head>" +
            "<style>.title { color: navy; } .hero { background-image: url('bg.png'); }</style>" +
            "<script>window.__NEXT_DATA__ = { tpl: '<img src=\"x.jpg\" style=\"background:url(a.png)\">' };</script>" +
            "</head><body>" +
            "<!-- <img src=\"comment.jpg\"> -->" +
            "<img src=\"real.jpg\" alt=\"a > b\">" +
            "<svg><g><svg><rect/></svg></g></svg>" +
            "</body></html>";

        var result = filter.FilterHtml(html, snap);

        // Script, safe style rules, and comments MUST be preserved; Wave 06 HIGH-64 sanitizes background-image url(...) at I=85
        Assert.Contains("window.__NEXT_DATA__ = { tpl: '<img src=\"x.jpg\" style=\"background:url(a.png)\">' };", result.Html);
        Assert.Contains(".title { color: navy; }", result.Html);
        Assert.DoesNotContain("url('bg.png')", result.Html);
        Assert.Contains("<!-- <img src=\"comment.jpg\"> -->", result.Html);

        // Real <img> and nested <svg> MUST be filtered cleanly with no orphan </svg>
        Assert.DoesNotContain("src=\"real.jpg\"", result.Html);
        Assert.DoesNotContain("</svg>", result.Html);
        Assert.True(result.ElementsReplaced >= 2);
    }

    [Fact]
    public void Bug02_And_Bug03_1B_Http11_Bodyless_WebSocket_And_Gzip_Handling()
    {
        // 1. Bodyless responses: HEAD, 204, 304, 100
        Assert.True(Http11.IsBodylessResponse("HEAD", 200));
        Assert.True(Http11.IsBodylessResponse("GET", 204));
        Assert.True(Http11.IsBodylessResponse("GET", 304));
        Assert.True(Http11.IsBodylessResponse("POST", 100));
        Assert.False(Http11.IsBodylessResponse("GET", 200));

        // 2. Status code parsing
        Assert.True(Http11.TryGetStatusCode("HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\n\r\n"u8, out int code));
        Assert.Equal(304, code);

        // 3. WebSocket Upgrade preserves Connection: Upgrade
        var wsReq = "GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"u8;
        Assert.True(Http11.IsWebSocketUpgradeRequest(wsReq));
        var rewrittenWs = Encoding.ASCII.GetString(Http11.RewriteRequestHeaders(wsReq));
        Assert.Contains("Connection: Upgrade", rewrittenWs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Upgrade: websocket", rewrittenWs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Connection: close", rewrittenWs, StringComparison.OrdinalIgnoreCase);

        // 4. Content-Encoding detection, decompression, and header stripping
        var respHead = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 42\r\n\r\n"u8;
        Assert.True(Http11.TryGetContentEncoding(respHead, out var enc));
        Assert.Equal("gzip", enc);

        var rewrittenResp = Encoding.ASCII.GetString(Http11.RewriteResponseHeadersForInspection(respHead, stripContentEncoding: true));
        Assert.DoesNotContain("Content-Encoding", rewrittenResp, StringComparison.OrdinalIgnoreCase);

        // Round-trip gzip decompression
        byte[] plain = Encoding.UTF8.GetBytes("<html><body>שלום עולם</body></html>");
        byte[] gz;
        using (var ms = new MemoryStream())
        {
            using (var gzs = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                gzs.Write(plain);
            gz = ms.ToArray();
        }
        byte[] decoded = Http11.DecompressContentEncoding(gz, "gzip");
        Assert.Equal(plain, decoded);
    }

    [Fact]
    public void Bug10_And_Perf02_1B_Streaming_UniquePatternDedup_And_HebrewStripInvisible()
    {
        var engine = new TextScoringEngine(new[] { "badterm" });
        var seen = new HashSet<int>();
        string carry = string.Empty;

        int h1 = engine.CountFlaggedWordsStreaming("first badterm here ", ref carry, seen);
        int h2 = engine.CountFlaggedWordsStreaming("second badterm again ", ref carry, seen);
        int h3 = engine.CountFlaggedWordsStreaming("third badterm repeat", ref carry, seen);

        Assert.Equal(1, h1);
        Assert.Equal(0, h2);
        Assert.Equal(0, h3);

        // Zero-LINQ StripInvisible on Hebrew RTL marks
        string hebrewWithRtl = "\u200Fשלום\u200E \u200Bעולם\uFEFF";
        Assert.Equal("שלום עולם", TextScoringEngine.StripInvisible(hebrewWithRtl));
    }
}
