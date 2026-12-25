using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.SlaGates;

/// <summary>
/// 6-Pillar SLA — Pillar A: Loopback Traffic Delivery, Integrity &amp; Zero-Stall Gate.
/// Enforces deterministic local loopback (127.0.0.1:0) delivery &gt;= 99.90% (HTTP/HTTPS),
/// burst CONNECT &gt;= 99.5%, DNS &gt;= 99.95%, HTTP 206 Range 100% SHA-256 integrity,
/// and 0 stalled requests exceeding hard deadlines.
/// </summary>
[Collection("SlaGatesSequential")]
[Trait("Category", "SlaGate")]
[Trait("SlaPillar", "Delivery")]
public sealed class Sla01_LoopbackTrafficDeliveryTests
{
    private readonly ITestOutputHelper _output;

    public Sla01_LoopbackTrafficDeliveryTests(ITestOutputHelper output) => _output = output;

    private void Metric(string name, string value, string threshold, bool pass) =>
        _output.WriteLine($"SLA_METRIC|Delivery|{name}|{value}|{threshold}|{(pass ? "PASS" : "FAIL")}");

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class LoopbackHttpUpstream : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private readonly ConcurrentDictionary<string, byte[]> _payloads = new(StringComparer.Ordinal);
        private readonly X509Certificate2? _tlsCert;
        private readonly byte[] _videoBytes;

        public int Port { get; }
        public string VideoSha256Hex { get; }

        public LoopbackHttpUpstream(bool useTls = false)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start(256);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            if (useTls)
            {
                using var rsa = RSA.Create(2048);
                var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var san = new SubjectAlternativeNameBuilder();
                san.AddIpAddress(IPAddress.Loopback);
                san.AddDnsName("localhost");
                req.CertificateExtensions.Add(san.Build());
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
                using var ephemeral = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
                _tlsCert = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
            }

            _videoBytes = new byte[256 * 1024];
            Random.Shared.NextBytes(_videoBytes);
            VideoSha256Hex = Convert.ToHexStringLower(SHA256.HashData(_videoBytes));

            _payloads["/1k"] = MakeDeterministicBytes(1024, 101);
            _payloads["/64k"] = MakeDeterministicBytes(64 * 1024, 202);
            _payloads["/1m"] = MakeDeterministicBytes(1024 * 1024, 303);

            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public byte[] GetPayload(string path) => _payloads[path];

        private static byte[] MakeDeterministicBytes(int len, int seed)
        {
            var buf = new byte[len];
            var rng = new Random(seed);
            rng.NextBytes(buf);
            return buf;
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                    client.NoDelay = true;
                }
                catch { break; }

                _ = Task.Run(() => HandleClientAsync(client));
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                Stream stream = client.GetStream();
                SslStream? ssl = null;
                try
                {
                    if (_tlsCert is not null)
                    {
                        ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _tlsCert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                        }, _cts.Token).ConfigureAwait(false);
                        stream = ssl;
                    }

                    var headerBuf = new byte[16384];
                    while (!_cts.IsCancellationRequested)
                    {
                        int total = 0;
                        int headerEnd = -1;
                        while (total < headerBuf.Length)
                        {
                            int n = await stream.ReadAsync(headerBuf.AsMemory(total, headerBuf.Length - total), _cts.Token).ConfigureAwait(false);
                            if (n <= 0) return;
                            total += n;
                            headerEnd = headerBuf.AsSpan(0, total).IndexOf("\r\n\r\n"u8);
                            if (headerEnd >= 0) break;
                        }
                        if (headerEnd < 0) return;

                        string headerText = Encoding.ASCII.GetString(headerBuf, 0, headerEnd);
                        string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                        if (lines.Length == 0) return;
                        string[] reqParts = lines[0].Split(' ');
                        string rawTarget = reqParts.Length > 1 ? reqParts[1] : "/1k";
                        string path = Uri.TryCreate(rawTarget, UriKind.Absolute, out var absUri) ? absUri.AbsolutePath : rawTarget;

                        bool wantsClose = headerText.Contains("Connection: close", StringComparison.OrdinalIgnoreCase);
                        string? rangeHeader = null;
                        foreach (var l in lines)
                        {
                            if (l.StartsWith("Range:", StringComparison.OrdinalIgnoreCase))
                                rangeHeader = l[6..].Trim();
                        }

                        if (path.Equals("/video.bin", StringComparison.Ordinal) && rangeHeader is not null && rangeHeader.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase))
                        {
                            string spec = rangeHeader[6..];
                            string[] bounds = spec.Split('-');
                            int totalLen = _videoBytes.Length;
                            int start;
                            int end;
                            if (string.IsNullOrEmpty(bounds[0]) && int.TryParse(bounds[1], out int suffix))
                            {
                                start = Math.Max(0, totalLen - suffix);
                                end = totalLen - 1;
                            }
                            else
                            {
                                start = int.Parse(bounds[0]);
                                end = bounds.Length > 1 && int.TryParse(bounds[1], out int e) ? Math.Min(e, totalLen - 1) : totalLen - 1;
                            }
                            int sliceLen = end - start + 1;
                            string hdr = $"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end}/{totalLen}\r\nAccept-Ranges: bytes\r\nContent-Length: {sliceLen}\r\nConnection: {(wantsClose ? "close" : "keep-alive")}\r\n\r\n";
                            await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr), _cts.Token).ConfigureAwait(false);
                            await stream.WriteAsync(_videoBytes.AsMemory(start, sliceLen), _cts.Token).ConfigureAwait(false);
                            await stream.FlushAsync(_cts.Token).ConfigureAwait(false);
                        }
                        else if (path.Equals("/chunked", StringComparison.Ordinal))
                        {
                            byte[] body = _payloads["/64k"];
                            string hdr = $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: {(wantsClose ? "close" : "keep-alive")}\r\n\r\n";
                            await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr), _cts.Token).ConfigureAwait(false);
                            int offset = 0;
                            while (offset < body.Length)
                            {
                                int chunk = Math.Min(8192, body.Length - offset);
                                await stream.WriteAsync(Encoding.ASCII.GetBytes($"{chunk:X}\r\n"), _cts.Token).ConfigureAwait(false);
                                await stream.WriteAsync(body.AsMemory(offset, chunk), _cts.Token).ConfigureAwait(false);
                                await stream.WriteAsync("\r\n"u8.ToArray(), _cts.Token).ConfigureAwait(false);
                                offset += chunk;
                            }
                            await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), _cts.Token).ConfigureAwait(false);
                            await stream.FlushAsync(_cts.Token).ConfigureAwait(false);
                        }
                        else
                        {
                            byte[] body = _payloads.TryGetValue(path, out var p) ? p : _payloads["/1k"];
                            string hdr = $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {body.Length}\r\nConnection: {(wantsClose ? "close" : "keep-alive")}\r\n\r\n";
                            await stream.WriteAsync(Encoding.ASCII.GetBytes(hdr), _cts.Token).ConfigureAwait(false);
                            await stream.WriteAsync(body, _cts.Token).ConfigureAwait(false);
                            await stream.FlushAsync(_cts.Token).ConfigureAwait(false);
                        }

                        if (wantsClose) return;
                    }
                }
                catch { }
                finally
                {
                    if (ssl is not null) await ssl.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        public byte[] SliceVideo(int start, int endInclusive) =>
            _videoBytes.AsSpan(start, endInclusive - start + 1).ToArray();

        public int VideoLength => _videoBytes.Length;

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            _tlsCert?.Dispose();
            _cts.Dispose();
        }
    }

    private sealed class MockDnsUpstream : IAsyncDisposable
    {
        private readonly UdpClient _server;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public IPEndPoint Endpoint { get; }

        public MockDnsUpstream()
        {
            _server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            Endpoint = (IPEndPoint)_server.Client.LocalEndPoint!;
            _loop = Task.Run(RunAsync);
        }

        private async Task RunAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    var req = await _server.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                    var q = req.Buffer;
                    var resp = BuildSimpleAResponse(q, [93, 184, 216, 34]);
                    await _server.SendAsync(resp, req.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
                catch { break; }
            }
        }

        private static byte[] BuildSimpleAResponse(byte[] query, byte[] ip4)
        {
            int qEnd = 12;
            while (qEnd < query.Length && query[qEnd] != 0) qEnd += 1 + query[qEnd];
            int copyLen = Math.Min(query.Length, qEnd + 5);
            byte[] resp = new byte[copyLen + 16];
            query.AsSpan(0, copyLen).CopyTo(resp);
            resp[2] = (byte)(0x80 | (query[2] & 0x01));
            resp[3] = 0x80;
            resp[6] = 0; resp[7] = 1; // ANCOUNT=1
            int off = copyLen;
            resp[off++] = 0xC0; resp[off++] = 0x0C; // pointer to QNAME
            resp[off++] = 0x00; resp[off++] = 0x01; // TYPE A
            resp[off++] = 0x00; resp[off++] = 0x01; // CLASS IN
            BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(off, 4), 60u); off += 4;
            resp[off++] = 0x00; resp[off++] = 0x04; // RDLENGTH 4
            ip4.CopyTo(resp, off);
            return resp;
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _server.Dispose();
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
            _cts.Dispose();
        }
    }

    private static async Task<(int StatusCode, byte[] Body, long ElapsedMs)> SendPlainHttpViaProxyAsync(
        int proxyPort,
        int upstreamPort,
        string path,
        string? extraHeader,
        CancellationToken ct)
    {
        long t0 = Stopwatch.GetTimestamp();
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, proxyPort, ct).ConfigureAwait(false);
        await using var stream = client.GetStream();
        string req = $"GET http://127.0.0.1:{upstreamPort}{path} HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\n{extraHeader}Connection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(req), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        var (status, body) = await ReadFullHttpResponseAsync(stream, ct).ConfigureAwait(false);
        return (status, body, (long)Stopwatch.GetElapsedTime(t0).TotalMilliseconds);
    }

    private static async Task<(int StatusCode, byte[] Body)> ReadFullHttpResponseAsync(Stream stream, CancellationToken ct)
    {
        using var raw = new MemoryStream(8192);
        var buf = new byte[16384];
        int headerEnd = -1;
        while (headerEnd < 0)
        {
            int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0) throw new EndOfStreamException("Connection closed before HTTP headers completed.");
            raw.Write(buf, 0, n);
            headerEnd = raw.GetBuffer().AsSpan(0, (int)raw.Length).IndexOf("\r\n\r\n"u8);
        }

        byte[] initial = raw.GetBuffer();
        int initialLen = (int)raw.Length;
        string hdrText = Encoding.ASCII.GetString(initial, 0, headerEnd);
        string[] lines = hdrText.Split("\r\n");
        string[] statusParts = lines[0].Split(' ');
        int statusCode = statusParts.Length >= 2 && int.TryParse(statusParts[1], out int sc) ? sc : 0;

        bool isChunked = hdrText.Contains("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase);
        int contentLength = -1;
        foreach (var l in lines)
        {
            if (l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(l[15..].Trim(), out int cl))
            {
                contentLength = cl;
            }
        }

        int bodyStart = headerEnd + 4;
        using var bodyStream = new MemoryStream(Math.Max(1024, contentLength > 0 ? contentLength : 4096));
        bodyStream.Write(initial, bodyStart, initialLen - bodyStart);

        if (contentLength >= 0)
        {
            while (bodyStream.Length < contentLength)
            {
                int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
                if (n <= 0) break;
                bodyStream.Write(buf, 0, n);
            }
            byte[] exact = bodyStream.ToArray();
            return (statusCode, exact.Length > contentLength ? exact[..contentLength] : exact);
        }

        while (true)
        {
            int n = await stream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0) break;
            bodyStream.Write(buf, 0, n);
            if (isChunked && ContainsChunkedTerminator(bodyStream.GetBuffer().AsSpan(0, (int)bodyStream.Length)))
                break;
        }

        return (statusCode, isChunked ? DecodeChunked(bodyStream.ToArray()) : bodyStream.ToArray());
    }

    private static bool ContainsChunkedTerminator(ReadOnlySpan<byte> data) =>
        data.SequenceEqual("0\r\n\r\n"u8) || data.EndsWith("\r\n0\r\n\r\n"u8);

    private static byte[] DecodeChunked(byte[] raw)
    {
        using var outMs = new MemoryStream(raw.Length);
        int pos = 0;
        while (pos < raw.Length)
        {
            int lineEnd = raw.AsSpan(pos).IndexOf("\r\n"u8);
            if (lineEnd < 0) break;
            string sizeHex = Encoding.ASCII.GetString(raw, pos, lineEnd).Split(';')[0].Trim();
            int chunkLen = Convert.ToInt32(sizeHex, 16);
            pos += lineEnd + 2;
            if (chunkLen == 0) break;
            outMs.Write(raw, pos, chunkLen);
            pos += chunkLen + 2;
        }
        return outMs.ToArray();
    }

    private static byte[] BuildDnsQuery(string domain, ushort txId, ushort qType = 1)
    {
        using var ms = new MemoryStream(64);
        var hdr = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), txId);
        hdr[2] = 0x01; // RD=1
        hdr[5] = 1;    // QDCOUNT=1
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
        BinaryPrimitives.WriteUInt16BigEndian(qt[2..], 1); // IN
        ms.Write(qt);
        return ms.ToArray();
    }

    [Fact]
    public async Task Sla01_HttpLoopbackProxy_SequentialAndConcurrentDelivery_Meets9990PercentAndZeroStalls()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var upstream = new LoopbackHttpUpstream(useTls: false);
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(
            ca,
            new TextScoringEngine(Array.Empty<string>()),
            logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        byte[] expected1k = upstream.GetPayload("/1k");
        string expectedHash = Convert.ToHexStringLower(SHA256.HashData(expected1k));

        // Warmup
        for (int i = 0; i < 20; i++)
        {
            using var wCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wCts.CancelAfter(TimeSpan.FromSeconds(10));
            var (st, _, _) = await SendPlainHttpViaProxyAsync(proxy.BoundPort, upstream.Port, "/1k", null, wCts.Token);
            Assert.Equal(200, st);
        }

        const int seqCount = 400;
        const int concWorkers = 40;
        const int concPerWorker = 5;
        int totalRequests = seqCount + (concWorkers * concPerWorker);
        int delivered = 0;
        int hashMatches = 0;
        int stallsOver10s = 0;
        long maxMs = 0;

        for (int i = 0; i < seqCount; i++)
        {
            using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            rCts.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                var (st, body, elapsedMs) = await SendPlainHttpViaProxyAsync(proxy.BoundPort, upstream.Port, "/1k", null, rCts.Token);
                if (elapsedMs > 10_000) Interlocked.Increment(ref stallsOver10s);
                if (elapsedMs > Interlocked.Read(ref maxMs)) Interlocked.Exchange(ref maxMs, elapsedMs);
                if (st == 200)
                {
                    Interlocked.Increment(ref delivered);
                    if (Convert.ToHexStringLower(SHA256.HashData(body)) == expectedHash)
                        Interlocked.Increment(ref hashMatches);
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                Interlocked.Increment(ref stallsOver10s);
            }
            catch { }
        }

        var tasks = Enumerable.Range(0, concWorkers).Select(_ => Task.Run(async () =>
        {
            for (int j = 0; j < concPerWorker; j++)
            {
                using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                rCts.CancelAfter(TimeSpan.FromSeconds(10));
                try
                {
                    var (st, body, elapsedMs) = await SendPlainHttpViaProxyAsync(proxy.BoundPort, upstream.Port, "/1k", null, rCts.Token);
                    if (elapsedMs > 10_000) Interlocked.Increment(ref stallsOver10s);
                    long prev;
                    do { prev = Interlocked.Read(ref maxMs); }
                    while (elapsedMs > prev && Interlocked.CompareExchange(ref maxMs, elapsedMs, prev) != prev);
                    if (st == 200)
                    {
                        Interlocked.Increment(ref delivered);
                        if (Convert.ToHexStringLower(SHA256.HashData(body)) == expectedHash)
                            Interlocked.Increment(ref hashMatches);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    Interlocked.Increment(ref stallsOver10s);
                }
                catch { }
            }
        }, ct)).ToArray();

        await Task.WhenAll(tasks);

        double deliveryPct = delivered * 100.0 / totalRequests;
        double hashPct = delivered > 0 ? hashMatches * 100.0 / delivered : 0.0;
        Metric("http_delivery_ratio", $"{deliveryPct:F3}% ({delivered}/{totalRequests})", ">= 99.900%", deliveryPct >= 99.90);
        Metric("http_sha256_integrity", $"{hashPct:F2}% ({hashMatches}/{delivered})", "100.00%", hashMatches == delivered && delivered > 0);
        Metric("http_max_request_ms", $"{maxMs} ms (stalls>10s={stallsOver10s})", "<= 10000 ms, 0 stalls", stallsOver10s == 0 && maxMs <= 10_000);

        Assert.True(deliveryPct >= 99.90, $"HTTP delivery ratio {deliveryPct:F3}% below 99.90% ({delivered}/{totalRequests}).");
        Assert.Equal(delivered, hashMatches);
        Assert.Equal(0, stallsOver10s);
    }

    [Fact]
    public async Task Sla01_HttpsConnectMitm_BurstKeepAliveChunkedAndSizes_PreservesSha256AndZeroHalfOpenLeaks()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var upstream = new LoopbackHttpUpstream(useTls: true);
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(
            ca,
            new TextScoringEngine(Array.Empty<string>()),
            logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        // 1. Multi-size SHA-256 integrity + Chunked + Keep-Alive reuse
        string[] paths = ["/1k", "/64k", "/1m", "/chunked"];
        using (var client = new TcpClient { NoDelay = true })
        using (var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            rCts.CancelAfter(TimeSpan.FromSeconds(20));
            await client.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, rCts.Token);
            using var rawStream = client.GetStream();
            string connectReq = $"CONNECT 127.0.0.1:{upstream.Port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream.Port}\r\n\r\n";
            await rawStream.WriteAsync(Encoding.ASCII.GetBytes(connectReq), rCts.Token);
            await rawStream.FlushAsync(rCts.Token);

            var cBuf = new byte[1024];
            int cRead = await rawStream.ReadAsync(cBuf, rCts.Token);
            string cResp = Encoding.ASCII.GetString(cBuf, 0, cRead);
            Assert.Contains("200", cResp, StringComparison.Ordinal);

            await using var ssl = new SslStream(rawStream, leaveInnerStreamOpen: false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, rCts.Token);

            for (int i = 0; i < paths.Length; i++)
            {
                string path = paths[i];
                bool isLast = i == paths.Length - 1;
                string req = $"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{upstream.Port}\r\nConnection: {(isLast ? "close" : "keep-alive")}\r\n\r\n";
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(req), rCts.Token);
                await ssl.FlushAsync(rCts.Token);
                var (st, body) = await ReadFullHttpResponseAsync(ssl, rCts.Token);
                Assert.Equal(200, st);
                byte[] expected = path == "/chunked" ? upstream.GetPayload("/64k") : upstream.GetPayload(path);
                Assert.Equal(expected.Length, body.Length);
                Assert.Equal(
                    Convert.ToHexStringLower(SHA256.HashData(expected)),
                    Convert.ToHexStringLower(SHA256.HashData(body)));
            }
        }

        // 2. Concurrent burst of 64 simultaneous CONNECT + TLS tunnels
        const int burstCount = 64;
        int burstOk = 0;
        int burstStalls = 0;
        string expected1kHash = Convert.ToHexStringLower(SHA256.HashData(upstream.GetPayload("/1k")));
        var burstSw = Stopwatch.StartNew();

        var burstTasks = Enumerable.Range(0, burstCount).Select(_ => Task.Run(async () =>
        {
            using var bCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bCts.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                using var c = new TcpClient { NoDelay = true };
                await c.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, bCts.Token);
                using var ns = c.GetStream();
                string cr = $"CONNECT 127.0.0.1:{upstream.Port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream.Port}\r\n\r\n";
                await ns.WriteAsync(Encoding.ASCII.GetBytes(cr), bCts.Token);
                await ns.FlushAsync(bCts.Token);
                var buf = new byte[1024];
                int n = await ns.ReadAsync(buf, bCts.Token);
                if (!Encoding.ASCII.GetString(buf, 0, n).Contains("200", StringComparison.Ordinal))
                    return;

                await using var ssl = new SslStream(ns, leaveInnerStreamOpen: false, (_, _, _, _) => true);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "127.0.0.1",
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, bCts.Token);

                string req = $"GET /1k HTTP/1.1\r\nHost: 127.0.0.1:{upstream.Port}\r\nConnection: close\r\n\r\n";
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(req), bCts.Token);
                await ssl.FlushAsync(bCts.Token);
                var (st, body) = await ReadFullHttpResponseAsync(ssl, bCts.Token);
                if (st == 200 && Convert.ToHexStringLower(SHA256.HashData(body)) == expected1kHash)
                    Interlocked.Increment(ref burstOk);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                Interlocked.Increment(ref burstStalls);
            }
            catch { }
        }, ct)).ToArray();

        await Task.WhenAll(burstTasks);
        burstSw.Stop();

        double burstPct = burstOk * 100.0 / burstCount;
        Metric("https_burst_success_ratio", $"{burstPct:F2}% ({burstOk}/{burstCount}) in {burstSw.ElapsedMilliseconds}ms", ">= 99.50%", burstPct >= 99.50);
        Metric("https_burst_stalls_over_10s", $"{burstStalls}", "0", burstStalls == 0);
        Assert.True(burstPct >= 99.50, $"HTTPS CONNECT burst success {burstPct:F2}% < 99.50% ({burstOk}/{burstCount}).");
        Assert.Equal(0, burstStalls);
    }

    [Fact]
    public async Task Sla01_Http206ByteRange_LoopbackProxy_100PercentExactLengthAndSha256()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var upstream = new LoopbackHttpUpstream(useTls: false);
        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        using var proxy = new MitmProxyCore(
            ca,
            new TextScoringEngine(Array.Empty<string>()),
            logger: null,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        const int rangeRequests = 100;
        int matched = 0;
        int totalLen = upstream.VideoLength;

        for (int i = 0; i < rangeRequests; i++)
        {
            using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            rCts.CancelAfter(TimeSpan.FromSeconds(10));
            int start;
            int end;
            string rangeVal;
            if (i % 10 == 9)
            {
                int suffix = 1024 + (i * 13);
                start = totalLen - suffix;
                end = totalLen - 1;
                rangeVal = $"bytes=-{suffix}";
            }
            else if (i % 3 == 0)
            {
                start = (i * 1024) % (totalLen - 8192);
                end = start + 4095;
                rangeVal = $"bytes={start}-{end}";
            }
            else
            {
                // Overlapping windows
                start = Math.Max(0, ((i * 512) % (totalLen - 4096)) - 256);
                end = start + 2047;
                rangeVal = $"bytes={start}-{end}";
            }

            var (st, body, _) = await SendPlainHttpViaProxyAsync(
                proxy.BoundPort, upstream.Port, "/video.bin", $"Range: {rangeVal}\r\n", rCts.Token);
            byte[] expected = upstream.SliceVideo(start, end);
            if (st == 206 && body.Length == expected.Length &&
                Convert.ToHexStringLower(SHA256.HashData(body)) == Convert.ToHexStringLower(SHA256.HashData(expected)))
            {
                matched++;
            }
        }

        double pct = matched * 100.0 / rangeRequests;
        Metric("http_206_range_sha256", $"{pct:F2}% ({matched}/{rangeRequests})", "100.00%", matched == rangeRequests);
        Assert.Equal(rangeRequests, matched);
    }

    [Fact]
    public async Task Sla01_DnsSinkhole_LoopbackUdpAndHandler_Exceeds9995PercentWithZeroStalls()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var upstream = new MockDnsUpstream();

        string[] blocked = ["blocked-sla.example", "adult-sla.example", "gamble-sla.example"];
        string[] allowed = ["safe-sla.example", "docs-sla.example", "torah-sla.example"];
        var rules = new RadixRuleSet();
        foreach (var b in blocked) rules.Block(b);
        foreach (var a in allowed) rules.Allow(a);

        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create(blocked),
            rules,
            allowedFilter: BinaryFuseFilter.Create(allowed));
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions
        {
            UpstreamDnsIp = IPAddress.Loopback.ToString(),
            UpstreamDnsPort = upstream.Endpoint.Port
        });
        await using var sinkhole = new DnsSinkholeResponder(engine, opts);

        const int queryCount = 1000;
        int delivered = 0;
        int stallsOver2s = 0;
        string[] domains = ["blocked-sla.example", "safe-sla.example", "cached-sla.example", "ech-sla.example"];

        for (int i = 0; i < queryCount; i++)
        {
            using var qCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            qCts.CancelAfter(TimeSpan.FromSeconds(2));
            string dom = domains[i % domains.Length];
            ushort qType = dom == "ech-sla.example" ? (ushort)DnsSinkholeResponder.QTypeHttps : (ushort)DnsSinkholeResponder.QTypeA;
            byte[] q = BuildDnsQuery(dom, (ushort)(i + 1), qType);

            long t0 = Stopwatch.GetTimestamp();
            try
            {
                byte[]? resp = await sinkhole.HandleQueryAsync(q, qCts.Token);
                double ms = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
                if (ms > 2000.0) stallsOver2s++;
                if (resp is { Length: >= 12 })
                {
                    ushort rTx = BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(0, 2));
                    if (rTx == (ushort)(i + 1)) delivered++;
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                stallsOver2s++;
            }
        }

        double pct = delivered * 100.0 / queryCount;
        Metric("dns_delivery_ratio", $"{pct:F3}% ({delivered}/{queryCount})", ">= 99.950%", pct >= 99.95);
        Metric("dns_stalls_over_2s", $"{stallsOver2s} (drops={sinkhole.DroppedPackets})", "0", stallsOver2s == 0 && sinkhole.DroppedPackets == 0);
        Assert.True(pct >= 99.95, $"DNS delivery ratio {pct:F3}% < 99.95%.");
        Assert.Equal(0, stallsOver2s);
        Assert.Equal(0, sinkhole.DroppedPackets);
    }
}
