namespace Magen.Tests;

using System.Buffers;
using System.IO.Compression;
using System.Text;
using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

/// <summary>
/// Magen 2.3 Wave-3.5 Surgical Hotfix Regression Tests.
/// Verifies all 7 fixes identified by Wave-3 Auditor A:
///   W3-CRIT-01: WinDivert outbound loopback filter + ReverseNatTable IfIdx/SubIfIdx preservation
///   W3-CRIT-02: Live Func&lt;UnifiedPolicySnapshot&gt; DI registration wired to IUnifiedPolicyProvider.Current
///   W3-HIGH-01: Fail-closed TCP/53 DNS bypass elimination (only SelfPid or TrustedSystem allowed)
///   W3-HIGH-02: Zero ArrayPool leak in ReplayReadStream (returnToPool: true, single return, idempotent dispose)
///   W3-MED-01 : &gt;4 MB compressed/DOM HTML overflow streams buffered bytes + remainder via chunked framing
///   W3-MED-02 : Coalesced 1xx (100/103) + 200 OK preserves trailing bytes in head buffer
///   W3-MED-03 : Gray-band image AI escalation routes actual image bytes to InferImageAsync (not InferAsync/URL)
/// </summary>
public sealed class Wave3HotfixRegressionTests
{
    [Fact]
    public void W3_Crit01_WinDivertFilter_Uses_OutboundLoopback_And_Never_InboundLoopback()
    {
        var filter = WinDivertBoundary.NetworkFilter;

        Assert.DoesNotContain("inbound and loopback", filter, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(
            $"(outbound and loopback and (tcp.SrcPort == {Constants.MitmProxyPort} or udp.SrcPort == {Constants.DnsSinkholePort}))",
            filter,
            StringComparison.Ordinal);
    }

    [Fact]
    public void W3_Crit01_ReverseNatTable_And_PacketOps_Preserve_And_Restore_Original_IfIdx_And_SubIfIdx()
    {
        using var table = new ReverseNatTable(ttl: TimeSpan.FromMinutes(5), capacity: 128);
        long now = DateTimeOffset.UtcNow.UtcTicks;

        const uint clientIp = 0xC0A80132u; // 192.168.1.50
        const ushort clientPort = 54321;
        const uint remoteIp = 0x5DB8D822u; // 93.184.216.34
        const ushort remotePort = 443;
        const uint origIfIdx = 17u;
        const uint origSubIfIdx = 3u;

        Assert.True(table.Record(clientIp, clientPort, FlowInfo.ProtoTcp, remoteIp, remotePort, now, origIfIdx, origSubIfIdx));

        Assert.True(table.TryResolve(
            clientIp, clientPort, FlowInfo.ProtoTcp, now + 100,
            out var resolvedIp, out var resolvedPort, out var resolvedIfIdx, out var resolvedSubIfIdx));
        Assert.Equal(remoteIp, resolvedIp);
        Assert.Equal(remotePort, resolvedPort);
        Assert.Equal(origIfIdx, resolvedIfIdx);
        Assert.Equal(origSubIfIdx, resolvedSubIfIdx);

        // Build minimal 40-byte IPv4+TCP packet (reply from 127.0.0.1:8080 -> 192.168.1.50:54321)
        var pkt = new byte[40];
        pkt[0] = 0x45;
        pkt[2] = 0x00; pkt[3] = 40;
        pkt[9] = 6; // TCP
        pkt[12] = 127; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
        pkt[16] = 192; pkt[17] = 168; pkt[18] = 1; pkt[19] = 50;
        pkt[20] = (byte)(Constants.MitmProxyPort >> 8);
        pkt[21] = (byte)(Constants.MitmProxyPort & 0xFF);
        pkt[22] = (byte)(clientPort >> 8);
        pkt[23] = (byte)(clientPort & 0xFF);
        pkt[32] = 0x50;

        // First verify outbound NAT uses WinDivert outbound loopback flags (Outbound=1, Loopback=1, IfIdx=1)
        var outAddr = default(WindivertAddress);
        outAddr.SetOutbound(true);
        outAddr.SetLoopback(false);
        outAddr.IfIdx = origIfIdx;
        outAddr.SubIfIdx = origSubIfIdx;
        var outPkt = (byte[])pkt.Clone();
        Assert.True(PacketOps.ApplyOutboundNat(outPkt, Constants.MitmProxyPort, ref outAddr));
        Assert.True(outAddr.Outbound);
        Assert.True(outAddr.Loopback);
        Assert.Equal(1u, outAddr.IfIdx);

        // Now verify inbound Reverse-NAT restores original IfIdx & SubIfIdx with Outbound=0, Loopback=0
        var inAddr = default(WindivertAddress);
        inAddr.SetOutbound(true);
        inAddr.SetLoopback(true);
        inAddr.IfIdx = 1u;
        inAddr.SubIfIdx = 0u;

        Assert.True(PacketOps.ApplyInboundReverseNat(pkt, resolvedIp, resolvedPort, resolvedIfIdx, resolvedSubIfIdx, ref inAddr));
        Assert.False(inAddr.Outbound);
        Assert.False(inAddr.Loopback);
        Assert.Equal(origIfIdx, inAddr.IfIdx);
        Assert.Equal(origSubIfIdx, inAddr.SubIfIdx);
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));
    }

    [Fact]
    public void W3_Crit02_DiContainer_Resolves_Live_FuncUnifiedPolicySnapshot_From_IUnifiedPolicyProvider()
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Dns:UpstreamDnsIp"] = "1.1.1.1",
            ["Dns:UpstreamDnsPort"] = "53",
            ["AiWorker:AutoLaunchWorker"] = "false",
            ["ConfigApi:Port"] = "0",
        });
        builder.Services.AddLogging();
        builder.Services.AddMagenInterception();
        builder.Services.AddMagenFastPath();
        builder.Services.AddMagenInspection();
        builder.Services.AddMagenAI();
        builder.Services.AddMagenCore();
        builder.Services.AddOptions<DnsOptions>().BindConfiguration("Dns");
        builder.Services.AddOptions<IngestionOptions>().BindConfiguration("Ingestion");
        builder.Services.AddOptions<AiWorkerOptions>().BindConfiguration("AiWorker");
        builder.Services.AddOptions<ConfigApiOptions>().BindConfiguration("ConfigApi");

        using var host = builder.Build();

        var provider = host.Services.GetRequiredService<IUnifiedPolicyProvider>();
        var snapshotGetter = host.Services.GetRequiredService<Func<UnifiedPolicySnapshot>>();

        Assert.NotNull(snapshotGetter);
        Assert.Equal(provider.Current.Intensity, snapshotGetter().Intensity);

        // Mutate live intensity -> Func<UnifiedPolicySnapshot> MUST reflect the live update immediately!
        provider.UpdateIntensity(88.0);
        var updated = snapshotGetter();
        Assert.Equal(88.0, updated.Intensity);
        Assert.Equal(provider.Current.Version, updated.Version);
        Assert.True(updated.Dom.ImageAction != DomElementAction.Allow);
    }

    [Fact]
    public void W3_High01_Tcp53_DnsBypass_Is_Blocked_For_Untrusted_Processes_And_Allowed_Only_For_Self_Or_TrustedSystem()
    {
        uint selfPid = (uint)Environment.ProcessId;
        var untrusted = TrustDecision.FailSafeInspect("dig-tcp-bypass");
        var knownApp = new TrustDecision(TrafficTrust.KnownApplication, TrustAction.InspectMetadata, "app");
        var trustedSys = TrustDecision.TrustedSystem("windows-dnscache");

        Assert.False(WinDivertBoundary.ShouldAllowTcpDns(pid: 99999u, in untrusted));
        Assert.False(WinDivertBoundary.ShouldAllowTcpDns(pid: 0u, in untrusted));
        Assert.False(WinDivertBoundary.ShouldAllowTcpDns(pid: 4242u, in knownApp));
        Assert.True(WinDivertBoundary.ShouldAllowTcpDns(pid: selfPid, in untrusted));
        Assert.True(WinDivertBoundary.ShouldAllowTcpDns(pid: 1234u, in trustedSys));
    }

    [Fact]
    public async Task W3_High02_ReplayReadStream_Transfers_PooledBuffer_And_Disposes_Idempotently()
    {
        var ct = TestContext.Current.CancellationToken;
        var rented = ArrayPool<byte>.Shared.Rent(SniExtractor.MaxPeekBytes);
        var prefixPayload = "GET / HTTP/1.1\r\n"u8;
        prefixPayload.CopyTo(rented);

        using var inner = new MemoryStream("Host: example.com\r\n\r\n"u8.ToArray());
        var replay = new ReplayReadStream(rented, prefixPayload.Length, inner, returnToPool: true);

        var outBuf = new byte[64];
        int n1 = await replay.ReadAsync(outBuf.AsMemory(0, outBuf.Length), ct);
        int n2 = await replay.ReadAsync(outBuf.AsMemory(n1, outBuf.Length - n1), ct);
        var combined = Encoding.ASCII.GetString(outBuf, 0, n1 + n2);

        Assert.Equal("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", combined);

        // DisposeAsync + Dispose must be idempotent (zero double-return to ArrayPool)
        await replay.DisposeAsync();
        replay.Dispose();
    }

    [Fact]
    public async Task W3_Med01_CompressedHtml_Exceeding_BufferCap_Streams_Full_Body_Via_Chunked_Without_DataLoss()
    {
        var ct = TestContext.Current.CancellationToken;

        // Build a valid gzip-compressed HTML payload larger than a 1024-byte test cap
        var sb = new StringBuilder("<html><body>");
        for (int i = 0; i < 400; i++)
            sb.Append($"<p>Clean paragraph number {i} with distinct content {Guid.NewGuid():N}</p>");
        sb.Append("</body></html>");
        var originalPlain = Encoding.UTF8.GetBytes(sb.ToString());

        byte[] gzBody;
        using (var ms = new MemoryStream())
        {
            using (var gzs = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                gzs.Write(originalPlain);
            gzBody = ms.ToArray();
        }
        Assert.True(gzBody.Length > 2048, "Compressed body must exceed test buffer cap.");

        var respHeaderStr =
            $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {gzBody.Length}\r\n\r\n";
        var respHeaderBytes = Encoding.ASCII.GetBytes(respHeaderStr);

        // Put first 256 bytes of gzBody into head buffer, remainder in upstream stream
        var headBuf = new byte[32 * 1024];
        respHeaderBytes.CopyTo(headBuf, 0);
        int initialBody = 256;
        gzBody.AsSpan(0, initialBody).CopyTo(headBuf.AsSpan(respHeaderBytes.Length));
        using var upstream = new MemoryStream(gzBody[initialBody..]);
        using var browser = new MemoryStream();

        using var ca = new CertificateAuthority();
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(Array.Empty<string>()), logger: null)
        {
            MaxHtmlBufferBytes = 1024 // trigger overflow path deterministically
        };

        var ioBuf = new byte[16 * 1024];
        var keepAlive = await proxy.RelayResponseAsync(
            "example.com", "https://example.com/", "GET", 200,
            browser, upstream,
            headBuf, buffered: respHeaderBytes.Length + initialBody, headerEnd: respHeaderBytes.Length,
            ioBuf, ct);

        Assert.True(keepAlive);

        var written = browser.ToArray();
        int outHeadEnd = Http11.FindHeaderEnd(written);
        Assert.True(outHeadEnd > 0);

        var outHeadStr = Encoding.ASCII.GetString(written, 0, outHeadEnd);
        Assert.Contains("Transfer-Encoding: chunked", outHeadStr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content-Encoding: gzip", outHeadStr, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Content-Length:", outHeadStr, StringComparison.OrdinalIgnoreCase);

        // Decode chunked wire body and verify 100% byte-for-byte gzip fidelity!
        var decoder = new ChunkedDecoder();
        using var reassembledGz = new MemoryStream();
        decoder.Feed(written.AsSpan(outHeadEnd), slice =>
        {
            if (!slice.IsEmpty) reassembledGz.Write(slice);
        });
        Assert.True(decoder.Done);
        Assert.Equal(gzBody, reassembledGz.ToArray());

        var decompressed = Http11.DecompressContentEncoding(reassembledGz.ToArray(), "gzip");
        Assert.Equal(originalPlain, decompressed);
    }

    [Fact]
    public async Task W3_Med02_Coalesced_103EarlyHints_And_200Ok_InSingleTcpRead_Preserves_200Ok()
    {
        var ct = TestContext.Current.CancellationToken;
        const string interim103 =
            "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\n\r\n";
        const string final200 =
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nHello";

        var coalesced = Encoding.ASCII.GetBytes(interim103 + final200);
        using var upstream = new MemoryStream(coalesced);
        using var browser = new MemoryStream();
        var head = new byte[32 * 1024];

        var (hEnd, tRead, statusCode) = await MitmProxyCore.ReadFinalResponseHeadAsync(
            upstream, browser, head, head.Length, ct);

        // 103 was forwarded verbatim to browser
        Assert.Equal(interim103, Encoding.ASCII.GetString(browser.ToArray()));

        // 200 OK header + trailing body "Hello" were preserved intact in head
        Assert.Equal(200, statusCode);
        Assert.True(hEnd > 0);
        var parsed200Head = Encoding.ASCII.GetString(head, 0, hEnd);
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", parsed200Head, StringComparison.Ordinal);
        var trailingBody = Encoding.ASCII.GetString(head, hEnd, tRead - hEnd);
        Assert.Equal("Hello", trailingBody);
    }

    [Fact]
    public async Task W3_Med03_GrayBand_ImageEscalation_Routes_ImageBytes_To_InferImageAsync_Not_InferAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var fakeImageBytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46 };
        var spyChannel = new ImageSpyAiChannel(returnBlock: true);

        using var ca = new CertificateAuthority();
        using var proxy = new MitmProxyCore(
            ca,
            new TextScoringEngine(Array.Empty<string>()),
            logger: null,
            aiChannel: spyChannel);

        var snap = UnifiedPolicySnapshot.Create(50.0);
        var grayVerdict = new PixelHeuristicVerdict(
            Action: PixelVerdictAction.GrayEscalateToAi,
            ExposureScore0To100: 55.0,
            SkinRatio: 0.22,
            LargestBlobRatio: 0.14,
            SkinSmoothness: 0.65,
            AnomalyRatio: 0.18,
            UpperThirdSkinShare: 0.30,
            LowerTwoThirdsSkinShare: 0.70,
            AppliedIntensity: 50.0,
            TierId: "balanced",
            TextureRejected: false,
            PortraitDamped: false);

        var blocked = await proxy.EscalateGrayImageToAiAsync(
            fakeImageBytes, grayVerdict, snap, ct);

        Assert.True(blocked);
        Assert.Equal(0, spyChannel.TextCalls);
        Assert.Equal(1, spyChannel.ImageCalls);
        Assert.Equal(fakeImageBytes, spyChannel.LastImageBytes);
        Assert.InRange(spyChannel.LastBlockThreshold, 0.05f, 0.95f);
    }

    private sealed class ImageSpyAiChannel(bool returnBlock) : IAiInferenceChannel
    {
        public int TextCalls { get; private set; }
        public int ImageCalls { get; private set; }
        public byte[]? LastImageBytes { get; private set; }
        public float LastPriorLogOdds { get; private set; }
        public float LastBlockThreshold { get; private set; }

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            TextCalls++;
            return Task.FromResult<UnifiedVerdict?>(null);
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId,
            ReadOnlyMemory<byte> imageBytes,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f)
        {
            ImageCalls++;
            LastImageBytes = imageBytes.ToArray();
            LastPriorLogOdds = priorLogOdds;
            LastBlockThreshold = blockThreshold;

            var directive = returnBlock ? ActionDirective.BlockConnection : ActionDirective.Allow;
            double prob = returnBlock ? 0.91 : 0.08;
            var reason = returnBlock ? ReasonCode.ThresholdBlock : ReasonCode.ThresholdAllow;
            return Task.FromResult<UnifiedVerdict?>(new UnifiedVerdict(
                requestId,
                0,
                directive,
                SourceLayer.AiModel,
                prob,
                0,
                Array.Empty<string>(),
                false,
                reason));
        }
    }
}
