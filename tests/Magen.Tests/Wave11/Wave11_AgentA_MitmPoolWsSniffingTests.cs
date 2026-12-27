namespace Magen.Tests.Wave11;

using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CsCheck;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Xunit;

/// <summary>
/// Wave 11 — Agent A (SCR-20261222-11):
/// Deep behavioral, concurrency, socket, and property-based verification for:
/// MED-01 (UpstreamConnectionPool bucket eviction, case-insensitive Host, Dispose race, close_notify detection &amp; retry),
/// MED-02 (WebSocket 101 validation, idle timeout, RFC 6455 frame inspection),
/// MED-03 (&gt;64 MB request rejection BEFORE sending headers to upstream),
/// MED-05 (Magic-Byte Sniffing under full 32 KB headers, split chunks, gzip/deflate/br compression, HTML under text/plain),
/// MED-06 (CONNECT header &gt; 8 KB cap even when PeekClientHelloAsync reads &gt; 8 KB in one shot),
/// MED-13 (SniBypassList rooted paths only — zero CWD-relative injection).
/// </summary>
public sealed class Wave11_AgentA_MitmPoolWsSniffingTests
{
    private static (Socket Client, Socket Server, TcpListener Listener) CreateConnectedLoopbackPair()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        client.Connect(IPAddress.Loopback, port);
        var server = listener.AcceptSocket();
        server.NoDelay = true;
        return (client, server, listener);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-01: UpstreamConnectionPool (Key normalization, eviction, Dispose race, close_notify)
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("Example.COM", "example.com", 443, true)]
    [InlineData("  API.Example.ORG  ", "api.example.org", 443, true)]
    [InlineData("CDN.TEST.IL", "cdn.test.il", 80, false)]
    [InlineData("Sub.Domain.Co.Il", "sub.domain.co.il", 8443, true)]
    [InlineData("UPPER.CASE.NET", "upper.case.net", 8080, false)]
    [InlineData("Mixed.Case.Host", "mixed.case.host", 443, true)]
    public void Med01_UpstreamPoolKey_NormalizesHostToLowercase(string hostA, string hostB, int port, bool isTls)
    {
        var k1 = new UpstreamPoolKey(hostA, port, isTls);
        var k2 = new UpstreamPoolKey(hostB, port, isTls);
        Assert.Equal(k1, k2);
        Assert.Equal(k1.GetHashCode(), k2.GetHashCode());
        Assert.Equal(hostB, k1.Host);
    }

    [Fact]
    public void Med01_UpstreamConnectionPool_EvictsEmptyBucketsAcrossManyHosts()
    {
        using var pool = new UpstreamConnectionPool();
        for (int i = 0; i < 40; i++)
        {
            var (client, server, listener) = CreateConnectedLoopbackPair();
            try
            {
                var key = new UpstreamPoolKey($"HOST-{i}.Example.COM", 443, true);
                var conn = new PooledUpstreamConnection(new NetworkStream(client, ownsSocket: true), null);
                Assert.True(pool.TryReturn(key, conn));
                Assert.Equal(1, pool.BucketCount);

                // Rent using lowercase variant — must hit same bucket and evict empty queue!
                using var rented = pool.TryRent(new UpstreamPoolKey($"host-{i}.example.com", 443, true));
                Assert.NotNull(rented);
                Assert.Equal(0, pool.BucketCount);
                Assert.Equal(0, pool.TotalCount);
            }
            finally
            {
                try { server.Dispose(); } catch { }
                try { listener.Stop(); } catch { }
            }
        }
    }

    [Fact]
    public void Med01_PooledUpstreamConnection_IsAlive_RejectsTcpFinAndTlsCloseNotifyBytes()
    {
        // Case 1: Peer sends TCP FIN (SelectRead == true, Available == 0)
        {
            var (client, server, listener) = CreateConnectedLoopbackPair();
            try
            {
                using var conn = new PooledUpstreamConnection(new NetworkStream(client, ownsSocket: true), null);
                Assert.True(conn.IsAlive());
                server.Shutdown(SocketShutdown.Send);
                Thread.Sleep(20);
                Assert.False(conn.IsAlive());
            }
            finally
            {
                server.Dispose();
                listener.Stop();
            }
        }

        // Case 2: Peer sends TLS close_notify alert record (SelectRead == true, Available > 0)
        {
            var (client, server, listener) = CreateConnectedLoopbackPair();
            try
            {
                using var conn = new PooledUpstreamConnection(new NetworkStream(client, ownsSocket: true), null);
                Assert.True(conn.IsAlive());
                // Simulated TLS 1.2 Alert record (0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 = warning close_notify)
                server.Send(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 });
                Thread.Sleep(20);
                Assert.False(conn.IsAlive());
            }
            finally
            {
                server.Dispose();
                listener.Stop();
            }
        }
    }

    [Fact]
    public async Task Med01_UpstreamConnectionPool_DisposeRace_LeaksZeroSockets()
    {
        var ct = TestContext.Current.CancellationToken;
        using var pool = new UpstreamConnectionPool();
        var listeners = new List<TcpListener>();
        var servers = new List<Socket>();
        var conns = new List<PooledUpstreamConnection>();
        try
        {
            for (int i = 0; i < 24; i++)
            {
                var (c, s, l) = CreateConnectedLoopbackPair();
                listeners.Add(l);
                servers.Add(s);
                conns.Add(new PooledUpstreamConnection(new NetworkStream(c, ownsSocket: true), null));
            }

            var tasks = new List<Task>();
            for (int i = 0; i < conns.Count; i++)
            {
                int idx = i;
                tasks.Add(Task.Run(() =>
                {
                    var key = new UpstreamPoolKey($"race-{idx % 6}.example.com", 443, true);
                    if (!pool.TryReturn(key, conns[idx]))
                        conns[idx].Dispose();
                }, ct));
            }

            tasks.Add(Task.Run(() => pool.Dispose(), ct));
            await Task.WhenAll(tasks);

            Assert.Equal(0, pool.BucketCount);
            Assert.Equal(0, pool.TotalCount);
            Assert.Null(pool.TryRent(new UpstreamPoolKey("race-0.example.com", 443, true)));
        }
        finally
        {
            foreach (var s in servers) try { s.Dispose(); } catch { }
            foreach (var l in listeners) try { l.Stop(); } catch { }
        }
    }

    [Fact]
    public async Task Med01_RelayHttpAsync_RetriesOnFreshUpstreamWhenPooledUpstreamReturnsImmediateEof()
    {
        var ct = TestContext.Current.CancellationToken;
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), logger: null);

        var reqBytes = Encoding.ASCII.GetBytes(
            "GET /ok.txt HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
        var respBytes = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHELLO");

        using var browserStream = new DuplexMemoryStream(reqBytes);
        // Stale pooled upstream returns 0 bytes (immediate EOF / close_notify)
        using var staleUpstream = new DuplexMemoryStream(Array.Empty<byte>());
        using var freshUpstream = new DuplexMemoryStream(respBytes);

        int reconnectCalls = 0;
        await proxy.RelayHttpAsync(
            host: "example.com",
            isTls: false,
            tlsSni: null,
            browser: browserStream,
            upstream: staleUpstream,
            ct: ct,
            connectHost: null,
            reconnectFreshUpstream: _ =>
            {
                reconnectCalls++;
                return Task.FromResult<Stream>(freshUpstream);
            });

        Assert.Equal(1, reconnectCalls);
        var browserGot = Encoding.ASCII.GetString(browserStream.WrittenBytes);
        Assert.Contains("200 OK", browserGot, StringComparison.Ordinal);
        Assert.Contains("HELLO", browserGot, StringComparison.Ordinal);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-02: WebSocket 101 Validation, Idle Timeout & RFC 6455 Frame Inspection
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", true)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nconnection: keep-alive, Upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", true)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", false)] // Missing Upgrade: websocket
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", false)] // Wrong Upgrade protocol
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", false)] // Missing Connection: Upgrade
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", false)] // Missing Sec-WebSocket-Accept
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: short\r\n\r\n", false)] // Too short Sec-WebSocket-Accept
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nContent-Length: 42\r\n\r\n", false)] // CL smuggling
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nTransfer-Encoding: chunked\r\n\r\n", false)] // TE smuggling
    [InlineData("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false)] // CL+TE smuggling
    public void Med02_IsValidWebSocketUpgradeResponse_ValidatesStrictRfc6455(string rawHeaders, bool expectedValid)
    {
        var bytes = Encoding.ASCII.GetBytes(rawHeaders);
        Assert.Equal(expectedValid, MitmProxyCore.IsValidWebSocketUpgradeResponse(bytes));
    }

    [Fact]
    public async Task Med02_TunnelBidirectionalAsync_EnforcesIdleTimeoutInsteadOfHangingForever()
    {
        var ct = TestContext.Current.CancellationToken;
        using var silentA = new BlockingSilentStream();
        using var silentB = new BlockingSilentStream();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await MitmProxyCore.TunnelBidirectionalAsync(
            silentA, silentB, ct, textScoring: null, idleTimeout: TimeSpan.FromMilliseconds(120));
        sw.Stop();

        Assert.InRange(sw.ElapsedMilliseconds, 60, 4000);
    }

    private static byte[] BuildWsFrame(byte opcode, byte[] payload, bool masked, bool fin = true, byte[]? maskKey = null)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)((fin ? 0x80 : 0x00) | (opcode & 0x0F)));
        byte maskBit = masked ? (byte)0x80 : (byte)0x00;
        if (payload.Length < 126)
        {
            ms.WriteByte((byte)(maskBit | payload.Length));
        }
        else if (payload.Length <= ushort.MaxValue)
        {
            ms.WriteByte((byte)(maskBit | 126));
            var lenBuf = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)payload.Length);
            ms.Write(lenBuf);
        }
        else
        {
            ms.WriteByte((byte)(maskBit | 127));
            var lenBuf = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(lenBuf, (ulong)payload.Length);
            ms.Write(lenBuf);
        }

        if (masked)
        {
            var key = maskKey ?? new byte[] { 0x37, 0xFA, 0x21, 0x3D };
            ms.Write(key);
            for (int i = 0; i < payload.Length; i++)
                ms.WriteByte((byte)(payload[i] ^ key[i & 3]));
        }
        else
        {
            ms.Write(payload);
        }
        return ms.ToArray();
    }

    [Theory]
    [InlineData("Hello clean chat message!", false, true)]
    [InlineData("Hello masked clean chat message!", true, true)]
    [InlineData("שלום עולם, הודעה תקינה לחלוטין בצ׳אט", true, true)]
    [InlineData("hardcore porn xxx pornhub xvideos xnxx redtube onlyfans", false, false)]
    [InlineData("hardcore porn xxx pornhub xvideos xnxx redtube onlyfans", true, false)]
    public void Med02_WebSocketFrameInspector_ScoresUnmaskedAndMaskedTextFrames(string message, bool masked, bool expectedAllowed)
    {
        var scoring = new TextScoringEngine(new[] { "hardcore", "porn", "xxx", "pornhub", "xvideos", "xnxx", "redtube", "onlyfans" });
        var inspector = new WebSocketFrameInspector(scoring);
        var frame = BuildWsFrame(0x01, Encoding.UTF8.GetBytes(message), masked);
        Assert.Equal(expectedAllowed, inspector.InspectChunk(frame));
    }

    [Fact]
    public void Med02_WebSocketFrameInspector_HandlesByteByByteSplitAndFragmentedContinuations()
    {
        var scoring = new TextScoringEngine(new[] { "hardcore", "porn", "xxx", "pornhub", "xvideos", "xnxx", "redtube", "onlyfans" });
        var inspector = new WebSocketFrameInspector(scoring);

        // Fragmented masked text message split across 2 RFC 6455 frames + fed 1 byte at a time
        var part1 = BuildWsFrame(0x01, Encoding.UTF8.GetBytes("hardcore porn xxx pornhub "), masked: true, fin: false);
        var part2 = BuildWsFrame(0x00, Encoding.UTF8.GetBytes("xvideos xnxx redtube onlyfans"), masked: true, fin: true);
        var combined = part1.Concat(part2).ToArray();

        bool allowed = true;
        foreach (var b in combined)
        {
            if (!inspector.InspectChunk(new[] { b }))
            {
                allowed = false;
                break;
            }
        }
        Assert.False(allowed);
    }

    [Theory]
    [InlineData(0x02)] // Binary frame
    [InlineData(0x08)] // Close control frame
    [InlineData(0x09)] // Ping control frame
    [InlineData(0x0A)] // Pong control frame
    public void Med02_WebSocketFrameInspector_AllowsBinaryAndControlFrames(byte opcode)
    {
        var inspector = new WebSocketFrameInspector(new TextScoringEngine());
        var frame = BuildWsFrame(opcode, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01 }, masked: true);
        Assert.True(inspector.InspectChunk(frame));
    }

    [Fact]
    public async Task Med02_RelayHttpAsync_RejectsForged101WithoutSecWebSocketAccept()
    {
        var ct = TestContext.Current.CancellationToken;
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), logger: null);

        var wsReq = Encoding.ASCII.GetBytes(
            "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var bad101 = Encoding.ASCII.GetBytes(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: not-ws\r\nConnection: close\r\n\r\n");

        using var browser = new DuplexMemoryStream(wsReq);
        using var upstream = new DuplexMemoryStream(bad101);

        var keepAlive = await proxy.RelayHttpAsync("example.com", false, null, browser, upstream, ct);
        Assert.False(keepAlive);
        Assert.Empty(browser.WrittenBytes); // 101 was NOT forwarded to browser!
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-03: Reject > 64 MB Request Body BEFORE Writing Any Headers to Upstream
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(64L * 1024 * 1024 + 1)]
    [InlineData(65L * 1024 * 1024)]
    [InlineData(128L * 1024 * 1024)]
    [InlineData(1024L * 1024 * 1024)]
    public async Task Med03_RelayHttpAsync_RejectsOversizedRequestBeforeSendingAnyBytesToUpstream(long contentLength)
    {
        var ct = TestContext.Current.CancellationToken;
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), logger: null);

        var oversizedReq = Encoding.ASCII.GetBytes(
            $"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {contentLength}\r\nConnection: close\r\n\r\n");

        using var browser = new DuplexMemoryStream(oversizedReq);
        using var upstream = new DuplexMemoryStream(Array.Empty<byte>());

        var keepAlive = await proxy.RelayHttpAsync("example.com", false, null, browser, upstream, ct);

        Assert.False(keepAlive);
        Assert.Empty(upstream.WrittenBytes); // CRITICAL: ZERO bytes sent to upstream!
        var browserReply = Encoding.ASCII.GetString(browser.WrittenBytes);
        Assert.StartsWith("HTTP/1.1 413 Payload Too Large", browserReply, StringComparison.Ordinal);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-05: Magic-Byte Sniffing (Full 32KB Headers, Split Chunks, GZip/Deflate/Brotli, HTML)
    // ════════════════════════════════════════════════════════════════════════

    private static byte[] CompressBytes(byte[] raw, string encoding)
    {
        using var ms = new MemoryStream();
        Stream s = encoding switch
        {
            "gzip" => new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "deflate" => new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "br" => new BrotliStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding))
        };
        using (s) { s.Write(raw, 0, raw.Length); }
        return ms.ToArray();
    }

    private static byte[] WrapInTinyChunks(byte[] raw, int chunkSize)
    {
        using var ms = new MemoryStream();
        for (int i = 0; i < raw.Length; i += chunkSize)
        {
            int take = Math.Min(chunkSize, raw.Length - i);
            var hdr = Encoding.ASCII.GetBytes($"{take:X}\r\n");
            ms.Write(hdr);
            ms.Write(raw, i, take);
            ms.Write("\r\n"u8);
        }
        ms.Write("0\r\n\r\n"u8);
        return ms.ToArray();
    }

    [Theory]
    [InlineData("jpeg", "none", false, "RasterImage", false)]
    [InlineData("jpeg", "gzip", false, "RasterImage", false)]
    [InlineData("jpeg", "deflate", false, "RasterImage", false)]
    [InlineData("jpeg", "br", false, "RasterImage", false)]
    [InlineData("jpeg", "none", true, "RasterImage", false)]
    [InlineData("jpeg", "gzip", true, "RasterImage", false)]
    [InlineData("png", "none", false, "RasterImage", false)]
    [InlineData("png", "gzip", true, "RasterImage", false)]
    [InlineData("png", "br", true, "RasterImage", false)]
    [InlineData("gif", "deflate", true, "RasterImage", false)]
    [InlineData("webp", "gzip", false, "RasterImage", false)]
    [InlineData("svg", "none", false, "Svg", false)]
    [InlineData("svg", "gzip", true, "Svg", false)]
    [InlineData("svg", "br", false, "Svg", false)]
    [InlineData("mp4", "none", true, "Video", false)]
    [InlineData("webm", "gzip", false, "Video", false)]
    [InlineData("hls", "br", true, "Video", false)]
    [InlineData("html_doctype", "none", false, "None", true)]
    [InlineData("html_doctype", "gzip", false, "None", true)]
    [InlineData("html_doctype", "br", true, "None", true)]
    [InlineData("html_bom", "deflate", true, "None", true)]
    [InlineData("html_script", "gzip", false, "None", true)]
    [InlineData("plain_text", "none", false, "None", false)]
    [InlineData("plain_text", "gzip", true, "None", false)]
    public void Med05_SniffPayloadWithFramingAndEncoding_DetectsMediaAndHtmlAcrossChunkedAndCompressed(
        string kind, string encoding, bool splitChunked, string expectedMediaName, bool expectedHtml)
    {
        byte[] payload = kind switch
        {
            "jpeg" => new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46 },
            "png" => new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D },
            "gif" => Encoding.ASCII.GetBytes("GIF89a\x01\x00\x01\x00"),
            "webp" => Encoding.ASCII.GetBytes("RIFF\x24\x00\x00\x00WEBP"),
            "svg" => Encoding.UTF8.GetBytes("   <svg xmlns='http://www.w3.org/2000/svg'><rect/></svg>"),
            "mp4" => new byte[] { 0x00, 0x00, 0x00, 0x18, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m' },
            "webm" => new byte[] { 0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81 },
            "hls" => Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n"),
            "html_doctype" => Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>hi</body></html>"),
            "html_bom" => new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("  \r\n<html><body>hi</body></html>")).ToArray(),
            "html_script" => Encoding.UTF8.GetBytes("<script>alert(1)</script>"),
            _ => Encoding.UTF8.GetBytes("Just ordinary plain text with no markup.")
        };

        byte[] wire = encoding == "none" ? payload : CompressBytes(payload, encoding);
        if (splitChunked)
            wire = WrapInTinyChunks(wire, chunkSize: 2); // Split magic bytes across 2-byte chunks!

        var framing = splitChunked ? HttpFramingKind.Chunked : HttpFramingKind.ContentLength;
        var encHeader = encoding == "none" ? null : encoding;

        var actualMedia = MitmProxyCore.SniffPayloadWithFramingAndEncoding(wire, framing, encHeader, out bool actualHtml);
        Assert.Equal(Enum.Parse<SniffedMediaKind>(expectedMediaName), actualMedia);
        Assert.Equal(expectedHtml, actualHtml);
    }

    [Fact]
    public async Task Med05_RelayResponseAsync_SniffsHtmlEvenWhenHeadersFillFull32KbHeadBuffer()
    {
        var ct = TestContext.Current.CancellationToken;
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), logger: null);

        // Build an HTTP response whose headers fill the ENTIRE 32 KB head buffer (headerEnd == 32768)!
        var bodyBytes = Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>hardcore porn xxx pornhub xvideos xnxx redtube onlyfans</body></html>");
        var baseHdr = $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n";
        int targetLen = 32 * 1024;
        var sb = new StringBuilder(baseHdr);
        int padIdx = 0;
        while (sb.Length + 4 < targetLen)
        {
            int rem = targetLen - (sb.Length + 4);
            if (rem < 12) break;
            int valLen = Math.Min(200, rem - 10);
            sb.Append($"X-P{padIdx++:D3}: ").Append('a', valLen).Append("\r\n");
        }
        sb.Append("\r\n");
        var headBytes = Encoding.ASCII.GetBytes(sb.ToString());
        // Place headers in an exact-sized buffer so head.Length - headerEnd == 0!
        var headBuf = new byte[headBytes.Length];
        Buffer.BlockCopy(headBytes, 0, headBuf, 0, headBytes.Length);

        using var browser = new DuplexMemoryStream(Array.Empty<byte>());
        using var upstream = new DuplexMemoryStream(bodyBytes);
        var ioBuf = new byte[16 * 1024];

        await proxy.RelayResponseAsync(
            host: "example.com",
            requestUrl: "http://example.com/disguised",
            requestMethod: "GET",
            statusCode: 200,
            browser: browser,
            upstream: upstream,
            head: headBuf,
            buffered: headBuf.Length,
            headerEnd: headBuf.Length,
            ioBuf: ioBuf,
            ct: ct);

        var outText = Encoding.UTF8.GetString(browser.WrittenBytes);
        // Because MED-05 sniffed <!DOCTYPE html> despite full head buffer and Content-Type: text/plain,
        // the severe HTML payload MUST be blocked (not passed through raw)!
        Assert.DoesNotContain("pornhub", outText, StringComparison.OrdinalIgnoreCase);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-06: CONNECT Header > 8 KB Cap Enforcement
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(64, 64, true)]
    [InlineData(4096, 4096, true)]
    [InlineData(8192, 8192, true)]
    [InlineData(8193, 8193, false)]
    [InlineData(10240, 10240, false)]
    [InlineData(16389, 16389, false)]
    [InlineData(100, 120, false)] // Pipelined smuggled bytes after CONNECT
    [InlineData(0, 100, false)]
    [InlineData(-1, 100, false)]
    public void Med06_IsConnectHeaderWithinLimit_EnforcesStrict8KbCap(int headerEnd, int peekLen, bool expected)
    {
        Assert.Equal(expected, MitmProxyCore.IsConnectHeaderWithinLimit(headerEnd, peekLen));
    }

    [Fact]
    public async Task Med06_LiveMitmProxy_RejectsSingleWrite10KbConnectHeaderWith400()
    {
        var ct = TestContext.Current.CancellationToken;
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), logger: null, listenPort: 0);
        proxy.Start();
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, ct);
            await using var stream = tcp.GetStream();

            // Single 10 KB CONNECT request (> 8 KB MaxConnectHeaderBytes, < 16,389 B PeekClientHelloAsync buffer)
            var sb = new StringBuilder("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n");
            for (int i = 0; i < 120; i++)
                sb.Append($"X-Pad-{i:D3}: ").Append('Z', 80).Append("\r\n");
            sb.Append("\r\n");
            var connectBytes = Encoding.ASCII.GetBytes(sb.ToString());
            Assert.True(connectBytes.Length > MitmProxyCore.MaxConnectHeaderBytes);
            Assert.True(connectBytes.Length < 16389);

            await stream.WriteAsync(connectBytes, ct);
            await stream.FlushAsync(ct);

            var respBuf = new byte[1024];
            int n = await stream.ReadAsync(respBuf, ct);
            var respText = Encoding.ASCII.GetString(respBuf, 0, n);
            Assert.StartsWith("HTTP/1.1 400", respText, StringComparison.Ordinal);
        }
        finally
        {
            proxy.Stop();
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-13: SniBypassList Rooted Paths Only (Zero CWD-Relative Injection)
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med13_SniBypassList_AllSearchPathsAreRootedAndNeverRelativeToCwd()
    {
        var paths = SniBypassList.GetConfigSearchPaths();
        Assert.NotEmpty(paths);
        foreach (var p in paths)
        {
            Assert.True(Path.IsPathRooted(p), $"SniBypassList search path '{p}' MUST be rooted (MED-13).");
        }
    }

    [Fact]
    public void Med13_SniBypassList_IgnoresPoisonedArtifactsFileInCurrentWorkingDirectory()
    {
        var origCwd = Environment.CurrentDirectory;
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen_med13_{Guid.NewGuid():N}");
        try
        {
            var artDir = Path.Combine(tempDir, "artifacts");
            Directory.CreateDirectory(artDir);
            File.WriteAllText(
                Path.Combine(artDir, "sni-bypass-il.json"),
                """{"domains":["evil-injected-bypass.example"]}""");

            Environment.CurrentDirectory = tempDir;
            var list = SniBypassList.Load(overrides: null, logger: null);
            Assert.False(list.ShouldBypass("evil-injected-bypass.example"));
            Assert.True(list.ShouldBypass("login.gov.il")); // Default seeds intact
        }
        finally
        {
            Environment.CurrentDirectory = origCwd;
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Med01_Med06_CsCheck_PropertyVerification_SeededDeterministic()
    {
        // Deterministic CsCheck over UpstreamPoolKey case-folding & CONNECT header limits
        Gen.String[Gen.Char.AlphaNumeric, 1, 40].Select(Gen.Int[1, 65535], Gen.Bool)
            .Sample((host, port, isTls) =>
            {
                var upper = new UpstreamPoolKey(host.ToUpperInvariant(), port, isTls);
                var lower = new UpstreamPoolKey(host.ToLowerInvariant(), port, isTls);
                Assert.Equal(upper, lower);
                Assert.Equal(upper.GetHashCode(), lower.GetHashCode());
            }, iter: 80, seed: "Wave11-Med01-PoolKey", threads: 1);

        Gen.Int[-10, 20000].Select(Gen.Int[0, 20000])
            .Sample((headerEnd, peekLen) =>
            {
                bool ok = MitmProxyCore.IsConnectHeaderWithinLimit(headerEnd, peekLen);
                bool expected = headerEnd > 0 && headerEnd <= MitmProxyCore.MaxConnectHeaderBytes && headerEnd == peekLen;
                Assert.Equal(expected, ok);
            }, iter: 80, seed: "Wave11-Med06-ConnectCap", threads: 1);
    }

    // ── Test Stream Helpers ──────────────────────────────────────────────────

    private sealed class DuplexMemoryStream : Stream
    {
        private readonly MemoryStream _readStream;
        private readonly MemoryStream _writeStream = new();

        public DuplexMemoryStream(byte[] incoming) => _readStream = new MemoryStream(incoming, writable: false);
        public byte[] WrittenBytes => _writeStream.ToArray();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _readStream.Length;
        public override long Position { get => _readStream.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => _readStream.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => _readStream.ReadAsync(buffer, cancellationToken);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => _readStream.ReadAsync(buffer, offset, count, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => _writeStream.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => _writeStream.WriteAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => _writeStream.WriteAsync(buffer, offset, count, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class BlockingSilentStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => 0;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
        public override void Write(byte[] buffer, int offset, int count) { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
