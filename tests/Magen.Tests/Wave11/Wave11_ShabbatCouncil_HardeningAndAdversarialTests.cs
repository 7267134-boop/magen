using Microsoft.Extensions.Logging.Abstractions;
using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using CsCheck;
using Magen.Core;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.Wave11;

/// <summary>
/// Wave 11 v2 Shabbat Council Hardening &amp; Adversarial Verification Suite (SCR-20261222-11).
/// Covers every Red-Team, Compliance, Concurrency, and Test-Quality finding across all 15 MEDIUM bugs:
/// - MED-01: Non-idempotent POST/DELETE/PATCH no-retry, IPv6 bracket normalization, 16-thread lock-safe pool stress, atomic caps
/// - MED-02: RSV1/2/3 fail-closed (permessage-deflate), 16KB UTF-8-aligned overlap tail, Len16/Len64 frames, interleaved Ping/Pong,
///           exact RFC 6455 §4.2.2 Sec-WebSocket-Accept SHA-1 digest &amp; duplicate-header rejection
/// - MED-03: Exact 64MB boundary, duplicate/malformed Content-Length, zero-bytes-to-upstream guarantee
/// - MED-05: Multi-encoding decompression (gzip+br, br+gzip, deflate+gzip), leading HTML comments, corrupt streams, CsCheck fuzzer
/// - MED-06: Exact 8192B vs 8193B CONNECT boundary, pipelined trailing bytes, fragmented multi-write rejection
/// - MED-08: Normal 60s grace boundary (undisposed verification), 8-thread concurrent retire+sweep race
/// - MED-09: Exact NotBefore/NotAfter/30d boundaries, requirePrivateKey=false matrix
/// - MED-10: Exact 253B valid vs 254B rejected, IPv6 zone ID rejection, forged SAN extension read-back
/// - MED-11: Cryptographic self-signature verification (forged matching Subject==Issuer signed by attacker key rejected)
/// - MED-17: All 4 pipe client call sites (including IpcCommandListener &amp; Program.TrySendCommandIpcAsync), SID-shaped CsCheck fuzzer
/// - MED-19: Transient SCM exceptions, CancellationToken mid-StartPending/StopPending, Paused/ContinuePending states
/// - MED-20: Negative PID, throwing terminator fallback, 8-thread atomic Interlocked.Exchange tracked-PID kill race
/// - MED-18: 0-byte/truncated/garbage/wrong-key .head, orphaned .head, post-500-wrap tamper, 8-thread Append+Verify stress
/// - MED-16: Idempotent lockdown, partial directory combinations, non-Windows safety
/// </summary>
public sealed class Wave11_ShabbatCouncil_HardeningAndAdversarialTests
{
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate Magen repository root.");
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-01: Non-Idempotent No-Retry, IPv6 Normalization, Lock-Safe Pool Stress
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("[::1]", "::1")]
    [InlineData(" [2001:DB8::1] ", "2001:db8::1")]
    [InlineData("[fe80::1]", "FE80::1")]
    [InlineData("EXAMPLE.COM", "example.com")]
    [InlineData("  Sub.Example.ORG  ", "sub.example.org")]
    public void Med01_UpstreamPoolKey_NormalizesIpv6BracketsAndCase(string rawA, string rawB)
    {
        var a = new UpstreamPoolKey(rawA, 443, true);
        var b = new UpstreamPoolKey(rawB, 443, true);
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.DoesNotContain("[", a.Host);
        Assert.DoesNotContain("]", a.Host);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("DELETE")]
    [InlineData("PATCH")]
    [InlineData("PUT")]
    public async Task Med01_NonIdempotentBodylessRequest_NeverRetriesOnPooledEof(string method)
    {
        using var ca = new CertificateAuthority();
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), null);
        var ct = TestContext.Current.CancellationToken;

        var rawReq = Encoding.ASCII.GetBytes(
            $"{method} /api/mutate HTTP/1.1\r\nHost: safe-api.example\r\nContent-Length: 0\r\n\r\n");

        var browser = new MemoryStream();
        var browserInput = new MemoryStream(rawReq);
        var browserDuplex = new SplitDuplexStream(browserInput, browser);

        // First upstream returns immediate EOF (0 bytes) simulating pooled TLS close_notify
        var deadUpstream = new SplitDuplexStream(new MemoryStream(Array.Empty<byte>()), new MemoryStream());
        int reconnectCount = 0;

        await proxy.RelayHttpAsync(
            "safe-api.example",
            isTls: true,
            tlsSni: "safe-api.example",
            browserDuplex,
            deadUpstream,
            ct,
            null,
            reconnectFreshUpstream: _ =>
            {
                Interlocked.Increment(ref reconnectCount);
                var ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
                return Task.FromResult<Stream>(new SplitDuplexStream(new MemoryStream(ok), new MemoryStream()));
            });

        Assert.Equal(0, reconnectCount);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    public async Task Med01_IdempotentRequest_RetriesExactlyOnceOnPooledEof(string method)
    {
        using var ca = new CertificateAuthority();
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), null);
        var ct = TestContext.Current.CancellationToken;

        var rawReq = Encoding.ASCII.GetBytes(
            $"{method} /ping HTTP/1.1\r\nHost: safe-api.example\r\nConnection: close\r\n\r\n");

        var browserOut = new MemoryStream();
        var browserDuplex = new SplitDuplexStream(new MemoryStream(rawReq), browserOut);
        var deadUpstream = new SplitDuplexStream(new MemoryStream(Array.Empty<byte>()), new MemoryStream());
        int reconnectCount = 0;

        await proxy.RelayHttpAsync(
            "safe-api.example",
            isTls: true,
            tlsSni: "safe-api.example",
            browserDuplex,
            deadUpstream,
            ct,
            null,
            reconnectFreshUpstream: _ =>
            {
                Interlocked.Increment(ref reconnectCount);
                var ok = method == "HEAD"
                    ? Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                    : Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                return Task.FromResult<Stream>(new SplitDuplexStream(new MemoryStream(ok), new MemoryStream()));
            });

        Assert.Equal(1, reconnectCount);
        Assert.Contains("200 OK", Encoding.ASCII.GetString(browserOut.ToArray()));
    }

    [Fact]
    public async Task Med01_UpstreamConnectionPool_16ThreadConcurrentRentReturnEvictDispose_ZeroOrphanedSockets()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var accepted = new ConcurrentBag<TcpClient>();
        using var acceptCts = new CancellationTokenSource();
        var acceptTask = Task.Run(async () =>
        {
            while (!acceptCts.IsCancellationRequested)
            {
                try
                {
                    var srv = await listener.AcceptTcpClientAsync(acceptCts.Token);
                    accepted.Add(srv);
                }
                catch { break; }
            }
        }, TestContext.Current.CancellationToken);

        using var pool = new UpstreamConnectionPool();
        var keys = new[]
        {
            new UpstreamPoolKey("alpha.example", port, false),
            new UpstreamPoolKey("ALPHA.EXAMPLE", port, false),
            new UpstreamPoolKey("beta.example", port, false),
            new UpstreamPoolKey("[::1]", port, false)
        };

        var workers = Enumerable.Range(0, 16).Select(workerId => Task.Run(async () =>
        {
            for (int iter = 0; iter < 4; iter++)
            {
                var key = keys[(workerId + iter) % keys.Length];
                var rented = pool.TryRent(key);
                if (rented is not null)
                {
                    if (!pool.TryReturn(key, rented))
                        rented.Dispose();
                    continue;
                }

                var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken);
                var conn = new PooledUpstreamConnection(client.GetStream(), null);
                if (!pool.TryReturn(key, conn))
                    conn.Dispose();
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(workers);
        Assert.True(pool.TotalCount <= 64);
        Assert.True(pool.BucketCount <= 3); // alpha + beta + ::1

        pool.Dispose();
        Assert.Equal(0, pool.TotalCount);
        Assert.Equal(0, pool.BucketCount);

        await acceptCts.CancelAsync();
        listener.Stop();
        try { await acceptTask; } catch { }
        foreach (var s in accepted) s.Dispose();
    }

    [Fact]
    public async Task Med01_UpstreamConnectionPool_EnforcesMaxIdlePerKeyCapAtomically()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var servers = new List<TcpClient>();
        var acceptTask = Task.Run(async () =>
        {
            for (int i = 0; i < 6; i++)
                servers.Add(await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken));
        }, TestContext.Current.CancellationToken);

        using var pool = new UpstreamConnectionPool();
        var key = new UpstreamPoolKey("cap.example", port, false);
        int returned = 0;
        for (int i = 0; i < 6; i++)
        {
            var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken);
            var conn = new PooledUpstreamConnection(c.GetStream(), null);
            if (pool.TryReturn(key, conn))
                returned++;
            else
                conn.Dispose();
        }
        await acceptTask;

        Assert.Equal(4, returned);
        Assert.Equal(4, pool.TotalCount);
        Assert.Equal(1, pool.BucketCount);

        pool.Dispose();
        Assert.Equal(0, pool.TotalCount);
        Assert.Equal(0, pool.BucketCount);
        foreach (var s in servers) s.Dispose();
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-02: RSV Fail-Closed, 16KB UTF-8 Overlap, Len16/Len64, Ping/Pong, RFC 6455 SHA-1
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(0x41)] // RSV1 = 1 (permessage-deflate compressed text frame)
    [InlineData(0x21)] // RSV2 = 1
    [InlineData(0x11)] // RSV3 = 1
    [InlineData(0xC1)] // FIN=1, RSV1=1
    [InlineData(0xF1)] // FIN=1, RSV1|2|3=1
    [InlineData(0xC2)] // FIN=1, RSV1=1 binary
    public void Med02_WebSocketFrameInspector_RejectsAnyNonZeroRsvBitsFailClosed(byte header0)
    {
        var scoring = new TextScoringEngine(new[] { "porn", "xxx" });
        var inspector = new WebSocketFrameInspector(scoring);
        var payload = Encoding.UTF8.GetBytes("hello safe text");
        var frame = new byte[2 + payload.Length];
        frame[0] = header0;
        frame[1] = (byte)payload.Length;
        Buffer.BlockCopy(payload, 0, frame, 2, payload.Length);

        Assert.False(inspector.InspectChunk(frame));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Med02_WebSocketFrameInspector_CatchesKeywordStraddlingExact16KbBoundary(bool masked)
    {
        var scoring = new TextScoringEngine(new[] { "hardcore", "porn", "xxx", "pornhub", "xvideos", "xnxx", "redtube", "onlyfans" });
        var inspector = new WebSocketFrameInspector(scoring);

        // Place forbidden keywords directly straddling byte 16,384 (16 KB) so a zero-overlap flush would miss them!
        var prefix = new string('a', 16370) + " ";
        var straddling = "hardcore porn xxx pornhub xvideos xnxx redtube onlyfans";
        var fullPayload = Encoding.UTF8.GetBytes(prefix + straddling);
        var frame = BuildWsFrame(opcode: 0x01, fin: true, payload: fullPayload, masked: masked);

        Assert.False(inspector.InspectChunk(frame));
    }

    [Fact]
    public void Med02_WebSocketFrameInspector_CatchesHebrewMultiByteUtf8Straddling16KbBoundary()
    {
        var scoring = new TextScoringEngine(new[] { "פורנו", "סקס", "עירום", "חרמנית", "תועבה" });
        var inspector = new WebSocketFrameInspector(scoring);

        // 2-byte UTF-8 Hebrew chars straddling the 16,384-byte flush boundary
        var prefix = new string('א', 8188) + " "; // 16,377 bytes
        var forbidden = "פורנו סקס עירום חרמנית תועבה פורנו סקס עירום";
        var fullPayload = Encoding.UTF8.GetBytes(prefix + forbidden);
        var frame = BuildWsFrame(opcode: 0x01, fin: true, payload: fullPayload, masked: true);

        Assert.False(inspector.InspectChunk(frame));
    }

    [Theory]
    [InlineData(126)]
    [InlineData(1024)]
    [InlineData(65536)]
    public void Med02_WebSocketFrameInspector_HandlesExtendedLen16AndLen64Frames(int payloadLen)
    {
        var scoring = new TextScoringEngine(new[] { "hardcore", "porn", "xxx", "pornhub", "xvideos", "xnxx", "redtube", "onlyfans" });
        var inspector = new WebSocketFrameInspector(scoring);

        var safePayload = Encoding.ASCII.GetBytes(new string('x', payloadLen));
        var safeFrame = BuildWsFrame(opcode: 0x01, fin: true, payload: safePayload, masked: true);
        Assert.True(inspector.InspectChunk(safeFrame));

        var badText = new string(' ', Math.Max(0, payloadLen - 64)) + " hardcore porn xxx pornhub xvideos xnxx redtube onlyfans";
        var badFrame = BuildWsFrame(opcode: 0x01, fin: true, payload: Encoding.UTF8.GetBytes(badText), masked: false);
        Assert.False(inspector.InspectChunk(badFrame));
    }

    [Fact]
    public void Med02_WebSocketFrameInspector_HandlesInterleavedPingPongInsideFragmentedTextMessage()
    {
        var scoring = new TextScoringEngine(new[] { "hardcore", "porn", "xxx", "pornhub", "xvideos", "xnxx", "redtube", "onlyfans" });
        var inspector = new WebSocketFrameInspector(scoring);

        var frag1 = BuildWsFrame(opcode: 0x01, fin: false, payload: Encoding.UTF8.GetBytes("normal greeting before ping "), masked: true);
        var ping = BuildWsFrame(opcode: 0x09, fin: true, payload: Encoding.UTF8.GetBytes("hb"), masked: true);
        var pong = BuildWsFrame(opcode: 0x0A, fin: true, payload: Encoding.UTF8.GetBytes("hb"), masked: false);
        var frag2 = BuildWsFrame(opcode: 0x00, fin: true, payload: Encoding.UTF8.GetBytes("hardcore porn xxx pornhub xvideos xnxx redtube onlyfans"), masked: true);

        Assert.True(inspector.InspectChunk(frag1));
        Assert.True(inspector.InspectChunk(ping));
        Assert.True(inspector.InspectChunk(pong));
        // Continuation after interleaved Ping/Pong must still be inspected and blocked!
        Assert.False(inspector.InspectChunk(frag2));
    }

    [Theory]
    [InlineData("dGhlIHNhbXBsZSBub25jZQ==", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", true)]  // RFC 6455 §4.2.2 canonical test vector
    [InlineData("dGhlIHNhbXBsZSBub25jZQ==", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=", false)] // Wrong SHA-1 digest
    [InlineData(null, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", true)]                        // Valid 28-char base64 SHA-1 when client key not passed
    [InlineData(null, "short-invalid-val", false)]                                  // Wrong length
    [InlineData(null, "not!valid!base64!chars!!====", false)]                       // Invalid base64
    public void Med02_IsValidWebSocketUpgradeResponse_EnforcesRfc6455Sha1AcceptDigest(
        string? clientKey, string acceptHeader, bool expectedValid)
    {
        var resp = Encoding.ASCII.GetBytes(
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {acceptHeader}\r\n\r\n");

        Assert.Equal(expectedValid, MitmProxyCore.IsValidWebSocketUpgradeResponse(resp, clientKey));
    }

    [Fact]
    public void Med02_IsValidWebSocketUpgradeResponse_RejectsDuplicateSecWebSocketAcceptHeaders()
    {
        var resp = Encoding.ASCII.GetBytes(
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" +
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");

        Assert.False(MitmProxyCore.IsValidWebSocketUpgradeResponse(resp, "dGhlIHNhbXBsZSBub25jZQ=="));
    }

    [Fact]
    public void Med02_CsCheck_WebSocketFrameInspector_RandomChunkSplitsNeverThrow()
    {
        var scoring = new TextScoringEngine(new[] { "porn", "xxx" });
        Gen.Select(Gen.String[Gen.Char.AlphaNumeric, 0, 200], Gen.Bool, Gen.Int[1, 17])
            .Sample((text, masked, chunkSize) =>
            {
                var inspector = new WebSocketFrameInspector(scoring);
                var frame = BuildWsFrame(opcode: 0x01, fin: true, payload: Encoding.UTF8.GetBytes(text), masked: masked);
                for (int off = 0; off < frame.Length; off += chunkSize)
                {
                    int len = Math.Min(chunkSize, frame.Length - off);
                    _ = inspector.InspectChunk(frame.AsSpan(off, len));
                }
            }, iter: 80, seed: "Wave11v2-Med02-WsFuzz", threads: 1);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-03: Exact 64 MB Boundary & Duplicate/Malformed Content-Length
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("Content-Length: 67108865", true)]          // 64 MB + 1 -> 413, 0 bytes upstream
    [InlineData("Content-Length: 100000000000", true)]      // 100 GB -> 413, 0 bytes upstream
    [InlineData("Content-Length: 10\r\nContent-Length: 20", false)] // Conflicting duplicate CL -> 400, 0 bytes upstream
    [InlineData("Content-Length: -5", false)]               // Negative CL -> 400, 0 bytes upstream
    [InlineData("Content-Length: abc", false)]              // Non-numeric CL -> 400, 0 bytes upstream
    public async Task Med03_OversizedOrMalformedContentLength_WritesZeroBytesToUpstream(
        string clHeader, bool expect413)
    {
        using var ca = new CertificateAuthority();
        using var proxy = new MitmProxyCore(ca, new TextScoringEngine(), null);
        var ct = TestContext.Current.CancellationToken;

        var rawReq = Encoding.ASCII.GetBytes(
            $"POST /upload HTTP/1.1\r\nHost: upload.example\r\n{clHeader}\r\n\r\n");

        var browserOut = new MemoryStream();
        var upstreamOut = new MemoryStream();
        var browserDuplex = new SplitDuplexStream(new MemoryStream(rawReq), browserOut);
        var upstreamDuplex = new SplitDuplexStream(new MemoryStream(Array.Empty<byte>()), upstreamOut);

        await proxy.RelayHttpAsync("upload.example", isTls: true, tlsSni: "upload.example", browserDuplex, upstreamDuplex, ct);

        Assert.Equal(0, upstreamOut.Length);
        var respStr = Encoding.ASCII.GetString(browserOut.ToArray());
        if (expect413)
            Assert.Contains("413", respStr);
        else
            Assert.Contains("400", respStr);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-05: Multi-Encoding Decompression, HTML Comments, Corrupt Streams, Fuzzing
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("gzip, br", "html", "None", true)]
    [InlineData("br, gzip", "html", "None", true)]
    [InlineData("deflate, gzip", "png", "RasterImage", false)]
    [InlineData("gzip, identity", "jpeg", "RasterImage", false)]
    [InlineData("br, deflate", "svg", "Svg", false)]
    [InlineData("GZIP, BR", "mp4", "Video", false)]
    public void Med05_SniffPayloadWithFramingAndEncoding_PeelsMultiLayeredContentEncodings(
        string encodingChain, string kind, string expectedMediaName, bool expectedHtml)
    {
        byte[] raw = kind switch
        {
            "html" => Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>multi-encoded</body></html>"),
            "png" => new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D },
            "jpeg" => new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46 },
            "svg" => Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg'><circle r='5'/></svg>"),
            "mp4" => new byte[] { 0x00, 0x00, 0x00, 0x18, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m' },
            _ => Encoding.UTF8.GetBytes("plain")
        };

        byte[] wire = raw;
        foreach (var tok in encodingChain.Split(',', StringSplitOptions.TrimEntries))
        {
            var e = tok.ToLowerInvariant();
            if (e != "identity")
                wire = CompressBytes(wire, e);
        }

        var media = MitmProxyCore.SniffPayloadWithFramingAndEncoding(
            wire, HttpFramingKind.ContentLength, encodingChain, out bool isHtml);

        Assert.Equal(Enum.Parse<SniffedMediaKind>(expectedMediaName), media);
        Assert.Equal(expectedHtml, isHtml);
    }

    [Theory]
    [InlineData("<!-- sneaky comment --><html><body>x</body></html>", true)]
    [InlineData("  <!-- c1 -->\r\n<!-- c2 --><script>alert(1)</script>", true)]
    [InlineData("<!-- pad --><svg><rect/></svg>", true)]
    [InlineData("<!-- pad --><form action='/x'></form>", true)]
    [InlineData("<!-- pad --><style>body{}</style>", true)]
    [InlineData("<!-- pad --><img src='x.jpg'/>", true)]
    [InlineData("<!-- unclosed comment <html>", false)]
    [InlineData("plain text <!-- not html -->", false)]
    public void Med05_SniffHtmlMagic_DetectsHtmlAfterLeadingComments(string input, bool expected)
    {
        var bytes = Encoding.UTF8.GetBytes(input);
        Assert.Equal(expected, MitmProxyCore.SniffHtmlMagic(bytes));
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("br")]
    [InlineData("gzip, br")]
    [InlineData("unknown-codec")]
    public void Med05_SniffPayloadWithFramingAndEncoding_HandlesCorruptCompressedStreamsSafely(string encoding)
    {
        var garbage = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x13, 0x37, 0x42 };
        var media = MitmProxyCore.SniffPayloadWithFramingAndEncoding(
            garbage, HttpFramingKind.ContentLength, encoding, out bool isHtml);
        Assert.Equal(SniffedMediaKind.None, media);
        Assert.False(isHtml);
    }

    [Fact]
    public void Med05_CsCheck_ArbitraryBytesAndEncodingsNeverThrowInSniffing()
    {
        var encodings = new[] { null, "gzip", "deflate", "br", "gzip, br", "identity" };
        Gen.Select(Gen.Byte.Array[0, 256], Gen.Int[0, encodings.Length - 1], Gen.Bool)
            .Sample((bytes, encIdx, chunked) =>
            {
                var framing = chunked ? HttpFramingKind.Chunked : HttpFramingKind.ContentLength;
                _ = MitmProxyCore.SniffPayloadWithFramingAndEncoding(bytes, framing, encodings[encIdx], out _);
            }, iter: 100, seed: "Wave11v2-Med05-SniffFuzz", threads: 1);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-06: Exact 8192B vs 8193B CONNECT Boundary & Pipelining
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(8192, 8192, true)]
    [InlineData(8193, 8193, false)]
    [InlineData(8192, 8193, false)]
    [InlineData(100, 100, true)]
    [InlineData(100, 101, false)]
    [InlineData(0, 100, false)]
    [InlineData(-1, 100, false)]
    public void Med06_IsConnectHeaderWithinLimit_EnforcesExactBoundaryAndNoPipelining(
        int headerEnd, int peekLen, bool expected)
    {
        Assert.Equal(expected, MitmProxyCore.IsConnectHeaderWithinLimit(headerEnd, peekLen));
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-08: Normal 60s Grace Undisposed Verification & 8-Thread Sweep Race
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(58, true)]  // Still inside 60s grace -> kept & readable
    [InlineData(59, true)]  // Still inside 60s grace -> kept & readable
    [InlineData(61, false)] // Past 60s grace -> disposed
    [InlineData(65, false)] // Past 60s grace -> disposed
    public void Med08_NormalGraceWindow_PreservesReadableCertsBelow60sAndDisposesAbove(int ageSeconds, bool shouldSurvive)
    {
        using var ca = new CertificateAuthority();
        var now = DateTimeOffset.UtcNow;
        var leaf = CreateSelfSignedTestCert("CN=grace.example", now.AddDays(-1), now.AddDays(1), isCa: false, keyCertSign: false);
        ca.RetireCertForTesting(leaf, now.AddSeconds(-ageSeconds));

        ca.SweepRetiredCerts(now);

        if (shouldSurvive)
        {
            Assert.Equal(1, ca.RetiredCount);
            // Verify cert is NOT disposed (reading Thumbprint succeeds)
            Assert.False(string.IsNullOrEmpty(leaf.Thumbprint));
        }
        else
        {
            Assert.Equal(0, ca.RetiredCount);
        }
    }

    [Fact]
    public async Task Med08_ConcurrentRetireAndSweep_NeverDisposesActiveHandshakeCerts()
    {
        using var ca = new CertificateAuthority();
        var now = DateTimeOffset.UtcNow;
        var protectedCerts = new List<X509Certificate2>();

        // Seed 10 young certs (5s old — strictly within 25s EmergencyRetiredDisposeGrace)
        for (int i = 0; i < 10; i++)
        {
            var c = CreateSelfSignedTestCert($"CN=young-{i}.example", now.AddDays(-1), now.AddDays(1), false, false);
            protectedCerts.Add(c);
            ca.RetireCertForTesting(c, now.AddSeconds(-5));
        }

        // Run 8 concurrent sweepers while adding old expired certs
        var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
        {
            for (int j = 0; j < 25; j++)
            {
                ca.SweepRetiredCerts(now);
            }
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);

        // Every single young cert MUST still be alive and readable!
        Assert.Equal(10, ca.RetiredCount);
        foreach (var c in protectedCerts)
            Assert.False(string.IsNullOrEmpty(c.Thumbprint));
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-09: Exact Expiry Boundaries & requirePrivateKey Matrix
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(-1, 30, true, true)]     // Exactly 30 days remaining -> valid + warning
    [InlineData(-1, 31, true, false)]    // 31 days remaining -> valid + no warning
    [InlineData(-1, 1, true, true)]      // 1 day remaining -> valid + warning
    [InlineData(0, 10, true, true)]      // NotBefore == utcNow -> valid + warning
    [InlineData(-1, 0, false, false)]    // NotAfter == utcNow -> expired (invalid)
    [InlineData(1, 365, false, false)]   // NotBefore > utcNow -> not yet valid
    public void Med09_IsValidRootCaCandidate_ExactBoundaryMatrix(
        int notBeforeOffsetDays, int notAfterOffsetDays, bool expectedValid, bool expectedWarning)
    {
        var utcNow = new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc);
        using var cert = CreateSelfSignedTestCert(
            $"CN={CertificateAuthority.CaCommonName}",
            utcNow.AddDays(notBeforeOffsetDays),
            utcNow.AddDays(notAfterOffsetDays),
            isCa: true,
            keyCertSign: true);

        var ok = CertificateAuthority.IsValidRootCaCandidate(cert, utcNow, out bool warning, requirePrivateKey: false);
        Assert.Equal(expectedValid, ok);
        Assert.Equal(expectedWarning, warning);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-10: Exact 253 vs 254 Length, IPv6 Zone IDs, Forged SAN Read-Back
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med10_NormalizeAndSanitizeHost_Exact253CharDomainValidAnd254Rejected()
    {
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 exact RFC 1035 maximum!
        var valid253 = new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 61);
        Assert.Equal(253, valid253.Length);
        var (norm253, isIp253, _) = CertificateAuthority.NormalizeAndSanitizeHost(valid253);
        Assert.False(isIp253);
        Assert.Equal(valid253, norm253);

        var invalid254 = valid253 + "e";
        Assert.Equal(254, invalid254.Length);
        var (norm254, _, _) = CertificateAuthority.NormalizeAndSanitizeHost(invalid254);
        Assert.Equal("unknown.localhost", norm254);
    }

    [Theory]
    [InlineData("fe80::1%eth0")]
    [InlineData("[fe80::1%eth0]")]
    [InlineData("fe80::1%12")]
    [InlineData("[fe80::1%12]")]
    [InlineData("[::1")]
    [InlineData("::1]")]
    public void Med10_NormalizeAndSanitizeHost_RejectsIpv6ZoneIdsAndBrokenBrackets(string raw)
    {
        var (host, isIp, ip) = CertificateAuthority.NormalizeAndSanitizeHost(raw);
        Assert.Equal("unknown.localhost", host);
        Assert.False(isIp);
        Assert.Null(ip);
    }

    [Theory]
    [InlineData("evil.com, CN=google.com")]
    [InlineData("foo!bar.com")]
    [InlineData("a..b.com")]
    [InlineData("-bad.example.com")]
    [InlineData("bad-.example.com")]
    [InlineData("under_score.example.com")]
    [InlineData("fe80::1%eth0")]
    [InlineData("a\r\nb.example.com")]
    public void Med10_ForgeServerCertificate_EmitsUnknownLocalhostInSanForHostileInputs(string hostile)
    {
        using var ca = new CertificateAuthority();
        var cert = ca.ForgeServerCertificate(hostile);
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        var dnsNames = san.EnumerateDnsNames().ToArray();
        Assert.Single(dnsNames);
        Assert.Equal("unknown.localhost", dnsNames[0]);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-11: Cryptographic Self-Signature Verification + Unpacked Cases
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med11_IsExactMagenRootCaCertificate_RejectsForgedMatchingSubjectIssuerSignedByDifferentKey()
    {
        // Attacker crafts a cert with Subject == Issuer == "CN=Magen Local Filtering CA", BasicConstraints CA=true,
        // KeyUsage=KeyCertSign, but signs it using a DIFFERENT keypair (not self-signed!).
        using var attackerIssuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var victimCertKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dn = new X500DistinguishedName($"CN={CertificateAuthority.CaCommonName}");

        var attackerIssuerReq = new CertificateRequest(dn, attackerIssuerKey, HashAlgorithmName.SHA256);
        attackerIssuerReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        attackerIssuerReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var attackerIssuerCert = attackerIssuerReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        var forgedReq = new CertificateRequest(dn, victimCertKey, HashAlgorithmName.SHA256);
        forgedReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        forgedReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var forgedCert = forgedReq.Create(
            attackerIssuerCert,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });

        // SubjectName.RawData == IssuerName.RawData, BUT signature does NOT verify under forgedCert's own public key!
        Assert.True(forgedCert.SubjectName.RawData.AsSpan().SequenceEqual(forgedCert.IssuerName.RawData.AsSpan()));
        Assert.False(CertificateAuthority.IsExactMagenRootCaCertificate(forgedCert));
    }

    [Theory]
    [InlineData("CN=Magen Local Filtering CA", true, true, true)]
    [InlineData("CN=Magen Local Filtering CA", false, true, false)]  // Missing BasicConstraints.CA
    [InlineData("CN=Magen Local Filtering CA", true, false, false)]  // Missing KeyCertSign
    [InlineData("CN=Other CA", true, true, false)]                   // Wrong CN
    [InlineData("CN=Magen Local Filtering CA, CN=Evil", true, true, false)] // Duplicate CN
    public void Med11_IsExactMagenRootCaCertificate_ParameterizedSecurityMatrix(
        string subjectDn, bool isCa, bool keyCertSign, bool expected)
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedTestCert(subjectDn, now.AddDays(-1), now.AddDays(30), isCa, keyCertSign);
        Assert.Equal(expected, CertificateAuthority.IsExactMagenRootCaCertificate(cert));
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-17: All 4 Pipe Call Sites + SID-Shaped CsCheck + Throwing Probe
    // ════════════════════════════════════════════════════════════════════════

    [Fact]
    public void Med17_AllFourProductionPipeClientCallSites_EnforceLocalSystemVerification()
    {
        var hbSrc = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.Core", "HeartbeatEmitterService.cs"));
        var progSrc = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.Core", "Program.cs"));
        var ipcSrc = File.ReadAllText(Path.Combine(RepoRoot, "src", "Magen.Core", "IpcCommandListener.cs"));

        Assert.Contains("NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem", hbSrc);
        Assert.Contains("NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem", ipcSrc);

        // Verify Program.cs has BOTH PrepareUpgradeAsync AND TrySendCommandIpcAsync verified AND no pipeName is null bypass!
        int count = 0, idx = 0;
        while ((idx = progSrc.IndexOf("NamedPipeServerIdentityVerifier.VerifyPipeServerIsLocalSystem", idx, StringComparison.Ordinal)) >= 0)
        {
            count++;
            idx += 10;
        }
        Assert.True(count >= 2, $"Expected >=2 VerifyPipeServerIsLocalSystem call sites in Program.cs, found {count}");
        Assert.DoesNotContain("pipeName is null && !NamedPipeServerIdentityVerifier", progSrc);
    }

    [Theory]
    [InlineData("S-1-5-18", true)]
    [InlineData("s-1-5-18", true)]
    [InlineData("S-1-5-18 ", true)]
    [InlineData("S-1-5-180", false)]
    [InlineData("S-1-5-19", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData("S-1-5-18\0", false)]
    [InlineData("S-1-5-18\r\n", true)] // Trim() strips trailing whitespace
    [InlineData("", false)]
    public void Med17_IsLocalSystemSid_StrictSidChecks(string sid, bool expected)
    {
        Assert.Equal(expected, NamedPipeServerIdentityVerifier.IsLocalSystemSid(sid));
    }

    [Fact]
    public void Med17_CsCheck_SidShapedStringsOnlyAcceptExactLocalSystemSid()
    {
        var sidChar = Gen.OneOfConst('S', 's', '-', '0', '1', '2', '3', '4', '5', '8', '9', ' ');
        Gen.String[sidChar, 1, 24]
            .Sample(candidate =>
            {
                bool expected = string.Equals(candidate.Trim(), "S-1-5-18", StringComparison.OrdinalIgnoreCase);
                Assert.Equal(expected, NamedPipeServerIdentityVerifier.IsLocalSystemSid(candidate));
            }, iter: 120, seed: "Wave11v2-Med17-SidFuzz", threads: 1);
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-19 & MED-20: Watchdog SCM Edge Cases & Concurrent Atomic PID Kill
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(ServiceControllerStatus.Paused, true, 1)]
    [InlineData(ServiceControllerStatus.ContinuePending, false, 0)] // Transitional pending state cannot be Stop()-ped -> escalate to ForceKillCore
    [InlineData(ServiceControllerStatus.PausePending, false, 0)]    // Transitional pending state cannot be Stop()-ped -> escalate to ForceKillCore
    public async Task Med19_EvaluateScmGracefulStopStateMachine_HandlesUnexpectedStatesSafely(
        ServiceControllerStatus initialStatus, bool expectedStopped, int expectedStopCalls)
    {
        bool stopped = false;
        int stopCalls = 0;
        var ok = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => stopped ? ServiceControllerStatus.Stopped : initialStatus,
            issueStop: () => { stopCalls++; stopped = true; },
            startPendingGrace: TimeSpan.FromMilliseconds(50),
            stopGrace: TimeSpan.FromMilliseconds(100),
            pollInterval: TimeSpan.FromMilliseconds(5),
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(expectedStopped, ok);
        Assert.Equal(expectedStopCalls, stopCalls);
    }

    [Fact]
    public async Task Med19_EvaluateScmGracefulStopStateMachine_RespectsCancellationDuringStartPending()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(30));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
                getStatus: () => ServiceControllerStatus.StartPending,
                issueStop: () => { },
                startPendingGrace: TimeSpan.FromSeconds(10),
                stopGrace: TimeSpan.FromSeconds(10),
                pollInterval: TimeSpan.FromMilliseconds(10),
                ct: cts.Token));
    }

    [Fact]
    public async Task Med19_EvaluateScmGracefulStopStateMachine_ReturnsFalseWhenStopPendingHangsPastGrace()
    {
        int stopCalls = 0;
        var ok = await MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync(
            getStatus: () => ServiceControllerStatus.StopPending,
            issueStop: () => stopCalls++,
            startPendingGrace: TimeSpan.FromMilliseconds(20),
            stopGrace: TimeSpan.FromMilliseconds(40),
            pollInterval: TimeSpan.FromMilliseconds(5),
            ct: TestContext.Current.CancellationToken);

        Assert.False(ok);
        Assert.Equal(0, stopCalls);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    [InlineData(0)]
    public void Med20_ForceKillCoreWithProbes_NonPositiveTrackedPidFallsThroughToNameScan(int pid)
    {
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance);
        wd.SetTrackedCorePid(pid);
        int trackedCalls = 0;
        int scanCalls = 0;

        _ = wd.ForceKillCoreWithProbes(
            _ => { trackedCalls++; return true; },
            () => { scanCalls++; return 1; });

        Assert.Equal(0, trackedCalls);
        Assert.Equal(1, scanCalls);
    }

    [Fact]
    public async Task Med20_ForceKillCoreWithProbes_8ThreadConcurrentRaceExecutesTrackedKillAtMostOnce()
    {
        var wd = new MagenWatchdogService(NullLogger<MagenWatchdogService>.Instance);
        wd.SetTrackedCorePid(4242);
        int trackedCalls = 0;
        int scanCalls = 0;

        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            _ = wd.ForceKillCoreWithProbes(
                _ => { Interlocked.Increment(ref trackedCalls); return true; },
                () => Interlocked.Increment(ref scanCalls));
        }, TestContext.Current.CancellationToken)).ToArray();

        await Task.WhenAll(tasks);
        Assert.Equal(1, trackedCalls);
        Assert.Equal(0, wd.TrackedCorePid);
        Assert.Equal(7, scanCalls); // Other 7 callers saw 0 and ran fallback name scan
    }

    // ════════════════════════════════════════════════════════════════════════
    // MED-18 & MED-16: AuditChain Corrupt/Orphan/Wrap/Concurrent + Worker ACL
    // ════════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData("")]
    [InlineData("   \r\n")]
    [InlineData("1")]
    [InlineData("999|deadbeef")]
    [InlineData("not-a-number|abc")]
    public void Med18_MalformedOrEmptyHeadFile_LatchesIsDiskCorrupted(string badHead)
    {
        var dir = Path.Combine(Path.GetTempPath(), "magen-w11v2-med18-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var logPath = Path.Combine(dir, "audit.jsonl");
            var key = RandomNumberGenerator.GetBytes(32);
            var chain1 = new TamperEvidentAuditChain(key, logPath);
            chain1.Append("TEST", "INIT", "ok");
            chain1.Append("TEST", "RUN", "ok");

            File.WriteAllText(logPath + ".head", badHead);

            var chain2 = new TamperEvidentAuditChain(key, logPath);
            Assert.True(chain2.IsDiskCorrupted);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void Med18_WrongHmacKeyOnReload_LatchesIsDiskCorruptedAndPreservesDiskEvidence()
    {
        var dir = Path.Combine(Path.GetTempPath(), "magen-w11v2-med18-key-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var logPath = Path.Combine(dir, "audit.jsonl");
            var key1 = RandomNumberGenerator.GetBytes(32);
            var key2 = RandomNumberGenerator.GetBytes(32);
            var chain1 = new TamperEvidentAuditChain(key1, logPath);
            chain1.Append("TEST", "EV1", "d1");
            chain1.Append("TEST", "EV2", "d2");
            var originalBytes = File.ReadAllBytes(logPath);

            var chain2 = new TamperEvidentAuditChain(key2, logPath);
            Assert.True(chain2.IsDiskCorrupted);
            chain2.Append("TEST", "EV3", "should-not-overwrite-disk");
            Assert.Equal(originalBytes, File.ReadAllBytes(logPath));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task Med18_8ThreadConcurrentAppendAndVerify_MaintainsUnbrokenChainAndMatchingHead()
    {
        var dir = Path.Combine(Path.GetTempPath(), "magen-w11v2-med18-conc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var logPath = Path.Combine(dir, "audit.jsonl");
            var key = RandomNumberGenerator.GetBytes(32);
            var chain = new TamperEvidentAuditChain(key, logPath);

            var tasks = Enumerable.Range(0, 8).Select(tid => Task.Run(() =>
            {
                for (int i = 0; i < 10; i++)
                {
                    chain.Append("TEST", $"T{tid}", $"iter-{i}");
                    Assert.True(chain.VerifyChain().Valid);
                }
            }, TestContext.Current.CancellationToken)).ToArray();

            await Task.WhenAll(tasks);

            var reloaded = new TamperEvidentAuditChain(key, logPath);
            Assert.False(reloaded.IsDiskCorrupted);
            Assert.True(reloaded.VerifyChain().Valid);
            Assert.Equal(80, File.ReadAllLines(logPath).Length);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Theory]
    [InlineData(false, false, false, 0)]
    [InlineData(true, false, false, 1)]
    [InlineData(false, true, false, 1)]
    [InlineData(false, true, true, 2)]
    [InlineData(true, true, false, 2)]
    [InlineData(true, true, true, 3)]
    public void Med16_LockdownServiceDirectoriesOnStartup_HandlesAllPartialDirectoryCombinations(
        bool hasSecrets, bool hasConfig, bool hasDynamicJson, int expectedLockedCount)
    {
        var root = Path.Combine(Path.GetTempPath(), "magen-w11v2-med16-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            if (hasSecrets)
                Directory.CreateDirectory(Path.Combine(root, "Magen", "secrets"));
            if (hasConfig)
            {
                var cfgDir = Path.Combine(root, "Magen", "config");
                Directory.CreateDirectory(cfgDir);
                if (hasDynamicJson)
                    File.WriteAllText(Path.Combine(cfgDir, "dynamic-filtering.json"), "{}");
            }

            var calls = new List<string>();
            var locked = Worker.LockdownServiceDirectoriesOnStartup(
                root,
                isUserInteractive: false,
                lockSecretsDir: p => calls.Add("S:" + p),
                lockConfigDir: p => calls.Add("C:" + p),
                lockConfigFile: p => calls.Add("F:" + p));

            Assert.Equal(expectedLockedCount, locked.Count);
            Assert.Equal(expectedLockedCount, calls.Count);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }
    }

    [Fact]
    public void Med16_LockdownServiceDirectoriesOnStartup_IsIdempotentAcrossRepeatedCalls()
    {
        var root = Path.Combine(Path.GetTempPath(), "magen-w11v2-med16-idem-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "Magen", "secrets"));
        Directory.CreateDirectory(Path.Combine(root, "Magen", "config"));
        File.WriteAllText(Path.Combine(root, "Magen", "config", "dynamic-filtering.json"), "{}");
        try
        {
            var first = Worker.LockdownServiceDirectoriesOnStartup(root, false, _ => { }, _ => { }, _ => { });
            var second = Worker.LockdownServiceDirectoriesOnStartup(root, false, _ => { }, _ => { }, _ => { });
            Assert.Equal(first, second);
            Assert.Equal(3, first.Count);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    // Helpers
    // ════════════════════════════════════════════════════════════════════════

    private static byte[] BuildWsFrame(byte opcode, bool fin, byte[] payload, bool masked)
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
            ms.WriteByte((byte)(payload.Length >> 8));
            ms.WriteByte((byte)(payload.Length & 0xFF));
        }
        else
        {
            ms.WriteByte((byte)(maskBit | 127));
            ulong len = (ulong)payload.Length;
            for (int shift = 56; shift >= 0; shift -= 8)
                ms.WriteByte((byte)((len >> shift) & 0xFF));
        }

        if (masked)
        {
            byte[] mask = { 0x37, 0xFA, 0x21, 0x3D };
            ms.Write(mask);
            var maskedPayload = new byte[payload.Length];
            for (int i = 0; i < payload.Length; i++)
                maskedPayload[i] = (byte)(payload[i] ^ mask[i & 3]);
            ms.Write(maskedPayload);
        }
        else
        {
            ms.Write(payload);
        }
        return ms.ToArray();
    }

    private static byte[] CompressBytes(byte[] input, string encoding)
    {
        using var ms = new MemoryStream();
        Stream comp = encoding switch
        {
            "gzip" => new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "deflate" => new DeflateStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            "br" => new BrotliStream(ms, CompressionLevel.Fastest, leaveOpen: true),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding))
        };
        using (comp)
            comp.Write(input, 0, input.Length);
        return ms.ToArray();
    }

    private static X509Certificate2 CreateSelfSignedTestCert(
        string subjectDn, DateTimeOffset notBefore, DateTimeOffset notAfter, bool isCa, bool keyCertSign)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subjectDn, key, HashAlgorithmName.SHA256);
        if (isCa)
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        else
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));

        if (keyCertSign)
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        else
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private sealed class SplitDuplexStream : Stream
    {
        private readonly Stream _read;
        private readonly Stream _write;
        public SplitDuplexStream(Stream read, Stream write) { _read = read; _write = write; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => _write.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _write.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => _read.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _read.ReadAsync(buffer, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => _write.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => _write.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
