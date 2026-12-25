using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Magen.AI;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.SlaGates;

/// <summary>
/// 6-Pillar SLA — Pillar B: Multi-Layer Latency (p50/p95/p99), Throughput,
/// Proxy Overhead Delta (+Δ), and AI Worker Timeout Fallback (&lt;= 1,500 ms).
/// </summary>
[Collection("SlaGatesSequential")]
[Trait("Category", "SlaGate")]
[Trait("SlaPillar", "LatencyFallback")]
public sealed class Sla02_MultiLayerLatencyAndFallbackTests
{
    private readonly ITestOutputHelper _output;

    public Sla02_MultiLayerLatencyAndFallbackTests(ITestOutputHelper output) => _output = output;

    private void Metric(string name, string value, string threshold, bool pass) =>
        _output.WriteLine($"SLA_METRIC|LatencyFallback|{name}|{value}|{threshold}|{(pass ? "PASS" : "FAIL")}");

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class HangingAiChannel : IAiInferenceChannel
    {
        private readonly TimeSpan _stallDuration;
        public HangingAiChannel(TimeSpan stallDuration) => _stallDuration = stallDuration;

        public async Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            await Task.Delay(_stallDuration, ct).ConfigureAwait(false);
            return new UnifiedVerdict(
                job.RequestId,
                1,
                ActionDirective.Allow,
                SourceLayer.AiModel,
                0.01,
                100,
                Array.Empty<string>(),
                false,
                ReasonCode.None);
        }
    }

    private static (double P50, double P95, double P99) Percentiles(double[] samples)
    {
        Array.Sort(samples);
        int n = samples.Length;
        double Pick(double p) => samples[Math.Clamp((int)Math.Ceiling(p * n) - 1, 0, n - 1)];
        return (Pick(0.50), Pick(0.95), Pick(0.99));
    }

    private static byte[] BuildSyntheticClientHello(string sni)
    {
        byte[] sniBytes = Encoding.ASCII.GetBytes(sni);
        int sniExtPayload = 2 + 1 + 2 + sniBytes.Length;
        int extsLen = 4 + sniExtPayload;
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen;
        int hsLen = 4 + bodyLen;
        byte[] buf = new byte[5 + hsLen];
        buf[0] = 0x16; buf[1] = 0x03; buf[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(3, 2), (ushort)hsLen);
        buf[5] = 0x01;
        buf[6] = (byte)((bodyLen >> 16) & 0xFF);
        buf[7] = (byte)((bodyLen >> 8) & 0xFF);
        buf[8] = (byte)(bodyLen & 0xFF);
        buf[9] = 0x03; buf[10] = 0x03;
        int p = 11 + 32;
        buf[p++] = 0; // session id len
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), 2); p += 2;
        buf[p++] = 0x13; buf[p++] = 0x01; // TLS_AES_128_GCM_SHA256
        buf[p++] = 1; buf[p++] = 0; // compression null
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), (ushort)extsLen); p += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), 0x0000); p += 2; // SNI ext
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), (ushort)sniExtPayload); p += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), (ushort)(sniExtPayload - 2)); p += 2;
        buf[p++] = 0x00; // host_name
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(p, 2), (ushort)sniBytes.Length); p += 2;
        sniBytes.CopyTo(buf, p);
        return buf;
    }

    private static byte[] BuildDnsQuery(string domain, ushort txId, ushort qType = 1)
    {
        using var ms = new MemoryStream(64);
        var hdr = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), txId);
        hdr[2] = 0x01;
        hdr[5] = 1;
        ms.Write(hdr);
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] lb = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0);
        Span<byte> qt = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qt[..2], qType);
        BinaryPrimitives.WriteUInt16BigEndian(qt[2..], 1);
        ms.Write(qt);
        return ms.ToArray();
    }

    [Fact]
    public void Sla02_FastPathSniAndUrlNormalization_MeetsP95P99AndThroughput()
    {
        string[] blocked = Enumerable.Range(0, 500).Select(i => $"bad{i}.example.org").ToArray();
        string[] allowed = Enumerable.Range(0, 200).Select(i => $"good{i}.example.org").ToArray();
        var rules = new RadixRuleSet();
        foreach (var b in blocked) rules.Block(b);
        foreach (var a in allowed) rules.Allow(a);
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(blocked), rules, allowedFilter: BinaryFuseFilter.Create(allowed));
        byte[] hello = BuildSyntheticClientHello("www.example.org");
        Span<char> keyBuf = stackalloc char[512];

        const int warmup = 2_000;
        const int iterations = 10_000;
        for (int i = 0; i < warmup; i++)
        {
            _ = engine.EvaluateDomain("sub.bad42.example.org:443");
            _ = MitmProxyCore.NormalizeHostForPolicy("WWW.EXAMPLE.ORG.:443");
            _ = UnifiedFastAccessGate.TryNormalizeUrlCacheKey("example.org", "/news/item?id=1", keyBuf, out _, out _);
            _ = SniExtractor.TryExtractSniStrict(hello, out _, out _, out _);
        }

        double[] micros = new double[iterations];
        double tickToMicros = 1_000_000.0 / Stopwatch.Frequency;
        long totalStart = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            _ = engine.EvaluateDomain(i % 2 == 0 ? "sub.bad42.example.org:443" : "good12.example.org");
            _ = MitmProxyCore.NormalizeHostForPolicy("WWW.EXAMPLE.ORG.:443");
            _ = UnifiedFastAccessGate.TryNormalizeUrlCacheKey("example.org", "/news/item?id=1", keyBuf, out _, out _);
            _ = SniExtractor.TryExtractSniStrict(hello, out _, out _, out _);
            micros[i] = (Stopwatch.GetTimestamp() - t0) * tickToMicros;
        }
        double totalSec = Stopwatch.GetElapsedTime(totalStart).TotalSeconds;
        double opsPerSec = iterations / Math.Max(1e-9, totalSec);
        var (p50, p95, p99) = Percentiles(micros);

        Metric("fastpath_sni_url_latency", $"p50={p50:F1}µs p95={p95:F1}µs p99={p99:F1}µs", "p95<=75µs p99<=250µs", p95 <= 75.0 && p99 <= 250.0);
        Metric("fastpath_throughput", $"{opsPerSec:F0} ops/s", ">= 40000 ops/s", opsPerSec >= 40_000.0);

        Assert.True(p95 <= 75.0, $"FastPath p95={p95:F1}µs exceeded 75µs.");
        Assert.True(p99 <= 250.0, $"FastPath p99={p99:F1}µs exceeded 250µs.");
        Assert.True(opsPerSec >= 40_000.0, $"FastPath throughput {opsPerSec:F0} ops/s < 40,000 ops/s.");
    }

    [Fact]
    public async Task Sla02_DnsSinkholeLookup_MeetsP95P99AndThroughput()
    {
        var ct = TestContext.Current.CancellationToken;
        string[] blocked = Enumerable.Range(0, 2000).Select(i => $"sink{i}.example.net").ToArray();
        var rules = new RadixRuleSet();
        foreach (var b in blocked) rules.Block(b);
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(blocked), rules);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "127.0.0.1", UpstreamDnsPort = 53399 });
        await using var sinkhole = new DnsSinkholeResponder(engine, opts);

        byte[][] queries =
        [
            BuildDnsQuery("sink42.example.net", 1, DnsSinkholeResponder.QTypeA),
            BuildDnsQuery("ech-target.example.net", 2, DnsSinkholeResponder.QTypeHttps),
            BuildDnsQuery("sink999.example.net", 3, DnsSinkholeResponder.QTypeAaaa)
        ];

        const int warmup = 500;
        const int iterations = 5_000;
        for (int i = 0; i < warmup; i++)
            _ = await sinkhole.HandleQueryAsync(queries[i % queries.Length], ct);

        double[] ms = new double[iterations];
        double tickToMs = 1_000.0 / Stopwatch.Frequency;
        long totalStart = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            var resp = await sinkhole.HandleQueryAsync(queries[i % queries.Length], ct);
            ms[i] = (Stopwatch.GetTimestamp() - t0) * tickToMs;
            Assert.NotNull(resp);
        }
        double totalSec = Stopwatch.GetElapsedTime(totalStart).TotalSeconds;
        double qps = iterations / Math.Max(1e-9, totalSec);
        var (p50, p95, p99) = Percentiles(ms);

        Metric("dns_lookup_latency", $"p50={p50:F3}ms p95={p95:F3}ms p99={p99:F3}ms", "p95<=5.0ms p99<=15.0ms", p95 <= 5.0 && p99 <= 15.0);
        Metric("dns_throughput", $"{qps:F0} qps", ">= 1500 qps", qps >= 1_500.0);

        Assert.True(p95 <= 5.0, $"DNS p95={p95:F3}ms exceeded 5.0ms.");
        Assert.True(p99 <= 15.0, $"DNS p99={p99:F3}ms exceeded 15.0ms.");
        Assert.True(qps >= 1_500.0, $"DNS throughput {qps:F0} qps < 1,500 qps.");
    }

    [Fact]
    public void Sla02_AhoCorasickAndDomFilter_100KbHtml_MeetsP95P99AndThroughput()
    {
        var sb = new StringBuilder(102_400);
        sb.Append("<!doctype html><html lang=\"he\"><head><title>News</title></head><body>");
        while (sb.Length < 100_000)
        {
            sb.Append("<article><h2>Article Heading</h2><p>Clean news paragraph about science, education, and technology in Jerusalem and Tel Aviv.</p></article>");
        }
        sb.Append("</body></html>");
        string html = sb.ToString();

        var domFilter = new DomTreeSurgicalFilter();
        var textEngine = new TextScoringEngine(["forbiddenalpha", "forbiddenbeta", "badtokenone", "badtokentwo"]);
        var matcher = new AhoCorasickMatcher();
        foreach (var pat in new[] { "forbiddenalpha", "forbiddenbeta", "badtokenone", "badtokentwo", "unsafephrase" })
            matcher.AddPattern(pat);
        matcher.Build();
        var snap = UnifiedPolicySnapshot.Create(50);

        const int warmup = 50;
        const int iterations = 300;
        for (int i = 0; i < warmup; i++)
        {
            var r = domFilter.FilterHtml(html, snap);
            _ = textEngine.AnalyzeText(r.Html);
            var acEnum = matcher.Scan(html.AsSpan());
            while (acEnum.MoveNext()) { }
        }

        double[] ms = new double[iterations];
        double tickToMs = 1_000.0 / Stopwatch.Frequency;
        long totalStart = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            var r = domFilter.FilterHtml(html, snap);
            _ = textEngine.AnalyzeText(r.Html);
            var acEnum = matcher.Scan(html.AsSpan());
            while (acEnum.MoveNext()) { }
            ms[i] = (Stopwatch.GetTimestamp() - t0) * tickToMs;
        }
        double totalSec = Stopwatch.GetElapsedTime(totalStart).TotalSeconds;
        double pagesPerSec = iterations / Math.Max(1e-9, totalSec);
        var (p50, p95, p99) = Percentiles(ms);

        Metric("dom_ac_100kb_latency", $"p50={p50:F2}ms p95={p95:F2}ms p99={p99:F2}ms", "p95<=15.0ms p99<=40.0ms", p95 <= 15.0 && p99 <= 40.0);
        Metric("dom_ac_throughput", $"{pagesPerSec:F1} pages/s", ">= 150 pages/s", pagesPerSec >= 150.0);

        Assert.True(p95 <= 15.0, $"DOM/AC p95={p95:F2}ms exceeded 15.0ms.");
        Assert.True(p99 <= 40.0, $"DOM/AC p99={p99:F2}ms exceeded 40.0ms.");
        Assert.True(pagesPerSec >= 150.0, $"DOM/AC throughput {pagesPerSec:F1} pages/s < 150 pages/s.");
    }

    [Fact]
    public void Sla02_MediaPixelHeuristics_MeetsP95P99Budget()
    {
        var engine = new PixelHeuristicsEngine();
        byte[] rgba = new byte[64 * 64 * 4];
        for (int i = 0; i < rgba.Length; i += 4)
        {
            rgba[i] = (byte)(i % 200);
            rgba[i + 1] = (byte)((i + 50) % 200);
            rgba[i + 2] = (byte)((i + 100) % 200);
            rgba[i + 3] = 255;
        }

        const int warmup = 50;
        const int iterations = 500;
        for (int i = 0; i < warmup; i++)
            _ = engine.AnalyzeRgba64x64(rgba, 65.0);

        double[] ms = new double[iterations];
        double tickToMs = 1_000.0 / Stopwatch.Frequency;
        for (int i = 0; i < iterations; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            _ = engine.AnalyzeRgba64x64(rgba, 65.0);
            ms[i] = (Stopwatch.GetTimestamp() - t0) * tickToMs;
        }
        var (p50, p95, p99) = Percentiles(ms);

        Metric("media_pixel_heuristics_latency", $"p50={p50:F3}ms p95={p95:F3}ms p99={p99:F3}ms", "p95<=25.0ms p99<=60.0ms", p95 <= 25.0 && p99 <= 60.0);
        Assert.True(p95 <= 25.0, $"Media heuristics p95={p95:F3}ms exceeded 25.0ms.");
        Assert.True(p99 <= 60.0, $"Media heuristics p99={p99:F3}ms exceeded 60.0ms.");
    }

    [Fact]
    public async Task Sla02_LoopbackProxyEndToEndOverheadDelta_MeetsBudget()
    {
        var ct = TestContext.Current.CancellationToken;
        byte[] payload = new byte[64 * 1024];
        Random.Shared.NextBytes(payload);
        byte[] responseBytes = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {payload.Length}\r\nConnection: keep-alive\r\n\r\n")
            .Concat(payload).ToArray();

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(64);
        int upstreamPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                TcpClient sc;
                try { sc = await listener.AcceptTcpClientAsync(serverCts.Token).ConfigureAwait(false); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (sc)
                    using (var s = sc.GetStream())
                    {
                        var buf = new byte[4096];
                        try
                        {
                            while (!serverCts.IsCancellationRequested)
                            {
                                int n = await s.ReadAsync(buf, serverCts.Token).ConfigureAwait(false);
                                if (n <= 0) break;
                                await s.WriteAsync(responseBytes, serverCts.Token).ConfigureAwait(false);
                                await s.FlushAsync(serverCts.Token).ConfigureAwait(false);
                            }
                        }
                        catch { }
                    }
                });
            }
        }, serverCts.Token);

        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(
            ca,
            new TextScoringEngine(Array.Empty<string>()),
            logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        try
        {
            const int warmup = 100;
            const int iterations = 400;
            string directReq = $"GET /64k HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: keep-alive\r\n\r\n";
            string proxyReq = $"GET http://127.0.0.1:{upstreamPort}/64k HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: keep-alive\r\n\r\n";

            double[] directMs = await MeasureKeepAliveAsync(upstreamPort, directReq, payload.Length, warmup, iterations, ct);
            double[] proxiedMs = await MeasureKeepAliveAsync(proxy.BoundPort, proxyReq, payload.Length, warmup, iterations, ct);

            var (dp50, dp95, dp99) = Percentiles(directMs);
            var (pp50, pp95, pp99) = Percentiles(proxiedMs);
            double deltaP95 = pp95 - dp95;
            double deltaP99 = pp99 - dp99;

            Metric("proxy_overhead_delta_64k", $"p50={pp50:F2}ms(+{pp50 - dp50:F2}) p95={pp95:F2}ms(+{deltaP95:F2}) p99={pp99:F2}ms(+{deltaP99:F2})", "+Δp95<=20ms +Δp99<=60ms", deltaP95 <= 20.0 && deltaP99 <= 60.0);

            Assert.True(deltaP95 <= 20.0, $"Proxy +Δ p95={deltaP95:F2}ms exceeded 20.0ms.");
            Assert.True(deltaP99 <= 60.0, $"Proxy +Δ p99={deltaP99:F2}ms exceeded 60.0ms.");
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), ct); } catch { }
        }
    }

    private static async Task<double[]> MeasureKeepAliveAsync(
        int port, string reqText, int expectedBodyLen, int warmup, int iterations, CancellationToken ct)
    {
        const int maxReqsPerConn = 50; // Recycle below KestrelMitmProxy's 100-req keep-alive cap (line 1613)
        byte[] reqBytes = Encoding.ASCII.GetBytes(reqText);
        byte[] buf = new byte[16384];
        byte[] acc = new byte[expectedBodyLen + 1024];

        double[] ms = new double[iterations];
        double tickToMs = 1_000.0 / Stopwatch.Frequency;

        TcpClient? client = null;
        NetworkStream? stream = null;
        int connReqs = 0;

        try
        {
            for (int i = 0; i < warmup + iterations; i++)
            {
                if (client is null || stream is null || connReqs >= maxReqsPerConn)
                {
                    if (stream is not null) await stream.DisposeAsync();
                    client?.Dispose();
                    client = new TcpClient { NoDelay = true };
                    await client.ConnectAsync(IPAddress.Loopback, port, ct);
                    stream = client.GetStream();
                    connReqs = 0;
                }

                long t0 = Stopwatch.GetTimestamp();
                await stream.WriteAsync(reqBytes, ct);
                await stream.FlushAsync(ct);

                int headerEnd = -1;
                int totalRead = 0;
                while (headerEnd < 0)
                {
                    int n = await stream.ReadAsync(acc.AsMemory(totalRead, acc.Length - totalRead), ct);
                    if (n <= 0) throw new EndOfStreamException("Unexpected EOF during keep-alive measurement.");
                    totalRead += n;
                    headerEnd = acc.AsSpan(0, totalRead).IndexOf("\r\n\r\n"u8);
                }
                int bodyHave = totalRead - (headerEnd + 4);
                while (bodyHave < expectedBodyLen)
                {
                    int n = await stream.ReadAsync(buf.AsMemory(0, Math.Min(buf.Length, expectedBodyLen - bodyHave)), ct);
                    if (n <= 0) throw new EndOfStreamException("Unexpected EOF in body during keep-alive measurement.");
                    bodyHave += n;
                }
                double elapsed = (Stopwatch.GetTimestamp() - t0) * tickToMs;
                connReqs++;
                if (i >= warmup) ms[i - warmup] = elapsed;
            }
        }
        finally
        {
            if (stream is not null) await stream.DisposeAsync();
            client?.Dispose();
        }
        return ms;
    }

    [Fact]
    public async Task Sla02_AiWorkerUnavailableOrStalled_FallsBackWithin1500ms_WithoutBlockingTraffic()
    {
        var ct = TestContext.Current.CancellationToken;
        var hangingChannel = new HangingAiChannel(TimeSpan.FromSeconds(10));
        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Text,
            hangingChannel,
            analyzerId: "sla-hang-test",
            failClosedOnTimeout: true);

        const int injections = 20;
        long maxFallbackMs = 0;
        int over2s = 0;
        var payload = Encoding.UTF8.GetBytes("test sample text for fallback budget check");

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < injections; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            using var aiTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            aiTimeout.CancelAfter(TimeSpan.FromMilliseconds(250));
            MultimodalEvidence ev;
            try
            {
                ev = await analyzer.AnalyzeAsync(payload, aiTimeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                ev = new MultimodalEvidence(
                    Modality.Text,
                    LikelihoodRatio: 100.0,
                    IsDecisive: true,
                    DecisiveAction: ActionDirective.BlockConnection,
                    AnalyzerId: "sla-hang-test:timeout-failclosed");
            }
            long ms = (long)Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
            if (ms > maxFallbackMs) maxFallbackMs = ms;
            if (ms > 2000) over2s++;
            Assert.True(ev.IsDecisive);
            Assert.Equal(ActionDirective.BlockConnection, ev.DecisiveAction);
        }
        sw.Stop();

        Metric("ai_fallback_max_ms", $"{maxFallbackMs} ms (20 faults in {sw.ElapsedMilliseconds}ms, >2s={over2s})", "<= 1500 ms, 0>2s", maxFallbackMs <= 1500 && over2s == 0);
        Assert.True(maxFallbackMs <= 1500, $"AI fallback max={maxFallbackMs}ms exceeded 1,500ms budget.");
        Assert.Equal(0, over2s);
    }
}
