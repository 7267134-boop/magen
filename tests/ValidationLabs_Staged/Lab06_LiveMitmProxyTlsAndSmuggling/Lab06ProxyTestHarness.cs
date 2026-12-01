using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Magen.Inspect.MitmProxy;

namespace Magen.Tests.ValidationLabs.Lab06_LiveMitmProxyTlsAndSmuggling;

/// <summary>
/// Shared live-socket loopback test harness and telemetry collector for Lab 06.
/// Centralizes MitmProxyCore, CertificateAuthority, dual-stack loopback upstreams,
/// Post-Quantum ClientHello framing, and Scorecard JSON emission.
/// </summary>
internal sealed class Lab06ProxyTestHarness : IAsyncDisposable
{
    public CertificateAuthority CertificateAuthority { get; }
    public MitmProxyCore Proxy { get; }
    public int ProxyPort => Proxy.BoundPort;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _proxyRunTask;

    private Lab06ProxyTestHarness(CertificateAuthority ca, MitmProxyCore proxy)
    {
        CertificateAuthority = ca;
        Proxy = proxy;
        _proxyRunTask = Task.Run(() => Proxy.StartAsync(_cts.Token));
    }

    /// <summary>
    /// Starts a live MitmProxyCore instance bound to ephemeral port 0 on both 127.0.0.1 and [::1].
    /// Set allowLoopbackUpstreamForTesting = true for throughput/protocol tests, false for SSRF Red-Team tests.
    /// </summary>
    public static async Task<Lab06ProxyTestHarness> StartAsync(
        bool allowLoopbackUpstreamForTesting = true,
        int? maxHtmlBufferBytes = null,
        CancellationToken ct = default)
    {
        var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var proxy = new MitmProxyCore(
            certificateAuthority: ca,
            listenPort: 0,
            allowLoopbackUpstreamForTesting: allowLoopbackUpstreamForTesting);

        if (maxHtmlBufferBytes.HasValue)
        {
            proxy.MaxHtmlBufferBytes = maxHtmlBufferBytes.Value;
        }

        var harness = new Lab06ProxyTestHarness(ca, proxy);
        var sw = Stopwatch.StartNew();
        while (proxy.BoundPort <= 0 && sw.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(10, ct);
        }

        if (proxy.BoundPort <= 0)
        {
            await harness.DisposeAsync();
            throw new InvalidOperationException("MitmProxyCore failed to bind an ephemeral loopback port within 5 seconds.");
        }

        return harness;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            await _proxyRunTask.WaitAsync(TimeSpan.FromSeconds(3));
        }
        catch
        {
            // Expected on cancellation
        }

        if (Proxy is IAsyncDisposable asyncProxy)
        {
            await asyncProxy.DisposeAsync();
        }
        else if (Proxy is IDisposable dispProxy)
        {
            dispProxy.Dispose();
        }

        if (CertificateAuthority is IDisposable dispCa)
        {
            dispCa.Dispose();
        }

        _cts.Dispose();
    }

    /// <summary>
    /// Opens a raw TCP connection to the proxy on IPv4 or IPv6 loopback.
    /// </summary>
    public async Task<TcpClient> ConnectRawAsync(bool ipv6 = false, CancellationToken ct = default)
    {
        var ip = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        var client = new TcpClient(ip.AddressFamily) { NoDelay = true };
        await client.ConnectAsync(ip, ProxyPort, ct);
        return client;
    }

    /// <summary>
    /// Performs an explicit HTTP CONNECT handshake through the proxy and returns the raw status line + headers.
    /// </summary>
    public static async Task<string> SendConnectAsync(Stream stream, string authority, CancellationToken ct = default)
    {
        var req = $"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n";
        var bytes = Encoding.ASCII.GetBytes(req);
        await stream.WriteAsync(bytes, ct);
        await stream.FlushAsync(ct);
        return await ReadHttpHeaderBlockAsync(stream, ct);
    }

    /// <summary>
    /// Upgrades a connected stream (after 200 Connection Established or Transparent TLS) using SslStream.
    /// </summary>
    public static async Task<SslStream> UpgradeClientTlsAsync(
        Stream innerStream,
        string targetHost,
        SslProtocols protocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CancellationToken ct = default)
    {
        var ssl = new SslStream(innerStream, leaveInnerStreamOpen: false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            EnabledSslProtocols = protocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        }, ct);
        return ssl;
    }

    public static async Task<string> ReadHttpHeaderBlockAsync(Stream stream, CancellationToken ct = default)
    {
        using var ms = new MemoryStream(512);
        var buf = new byte[1];
        int match = 0;
        while (ms.Length < 32768)
        {
            int n = await stream.ReadAsync(buf.AsMemory(0, 1), ct);
            if (n <= 0) break;
            byte b = buf[0];
            ms.WriteByte(b);
            match = (match, b) switch
            {
                (0, (byte)'\r') => 1,
                (1, (byte)'\n') => 2,
                (2, (byte)'\r') => 3,
                (3, (byte)'\n') => 4,
                (_, (byte)'\r') => 1,
                _ => 0
            };
            if (match == 4) break;
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    /// <summary>
    /// Builds a valid RFC 8446 TLS 1.3 ClientHello with optional Post-Quantum X25519MLKEM768 key_share padding
    /// so the handshake spans >= 2,400 bytes across 1 or 2 TLS records.
    /// </summary>
    public static byte[] BuildTls13ClientHello(
        string? sni,
        int postQuantumKeySharePaddingBytes = 0,
        bool splitAcrossTwoTlsRecords = false,
        string? secondDuplicateSni = null,
        bool rawIpSniLiteral = false)
    {
        using var extStream = new MemoryStream();

        // 1. Supported Versions extension (0x002b) -> TLS 1.3 (0x0304)
        WriteUInt16BE(extStream, 0x002b);
        WriteUInt16BE(extStream, 3);
        extStream.WriteByte(2);
        WriteUInt16BE(extStream, 0x0304);

        // 2. Post-Quantum Key Share padding extension (0x0033) BEFORE server_name to mimic Chrome X25519MLKEM768
        if (postQuantumKeySharePaddingBytes > 0)
        {
            WriteUInt16BE(extStream, 0x0033);
            WriteUInt16BE(extStream, (ushort)(postQuantumKeySharePaddingBytes + 6));
            WriteUInt16BE(extStream, (ushort)(postQuantumKeySharePaddingBytes + 4));
            WriteUInt16BE(extStream, 0x11ec); // X25519MLKEM768 group ID
            WriteUInt16BE(extStream, (ushort)postQuantumKeySharePaddingBytes);
            var keyShare = new byte[postQuantumKeySharePaddingBytes];
            for (int i = 0; i < keyShare.Length; i++) keyShare[i] = (byte)((i * 31 + 7) & 0xFF);
            extStream.Write(keyShare);
        }

        // 3. server_name (SNI) extension (0x0000)
        if (sni != null)
        {
            WriteSniExtension(extStream, sni, secondDuplicateSni, rawIpSniLiteral);
        }

        var extensions = extStream.ToArray();

        using var body = new MemoryStream();
        WriteUInt16BE(body, 0x0303); // legacy_version TLS 1.2
        body.Write(new byte[32]);    // random
        body.WriteByte(32);          // session_id len
        body.Write(new byte[32]);    // session_id
        WriteUInt16BE(body, 4);      // cipher_suites len
        WriteUInt16BE(body, 0x1301); // TLS_AES_128_GCM_SHA256
        WriteUInt16BE(body, 0x1302); // TLS_AES_256_GCM_SHA384
        body.WriteByte(1);           // compression_methods len
        body.WriteByte(0);           // null compression
        WriteUInt16BE(body, (ushort)extensions.Length);
        body.Write(extensions);

        var bodyBytes = body.ToArray();
        using var hs = new MemoryStream();
        hs.WriteByte(0x01); // ClientHello handshake type
        hs.WriteByte((byte)((bodyBytes.Length >> 16) & 0xFF));
        hs.WriteByte((byte)((bodyBytes.Length >> 8) & 0xFF));
        hs.WriteByte((byte)(bodyBytes.Length & 0xFF));
        hs.Write(bodyBytes);
        var handshakeBytes = hs.ToArray();

        using var records = new MemoryStream();
        if (splitAcrossTwoTlsRecords && handshakeBytes.Length > 1200)
        {
            int firstLen = 1180;
            int secondLen = handshakeBytes.Length - firstLen;
            WriteTlsRecord(records, handshakeBytes.AsSpan(0, firstLen));
            WriteTlsRecord(records, handshakeBytes.AsSpan(firstLen, secondLen));
        }
        else
        {
            WriteTlsRecord(records, handshakeBytes);
        }
        return records.ToArray();
    }

    private static void WriteSniExtension(MemoryStream extStream, string sni, string? secondSni, bool rawIp)
    {
        using var list = new MemoryStream();
        var hostBytes = Encoding.ASCII.GetBytes(sni);
        list.WriteByte(0x00); // host_name
        WriteUInt16BE(list, (ushort)hostBytes.Length);
        list.Write(hostBytes);

        if (secondSni != null)
        {
            var host2Bytes = Encoding.ASCII.GetBytes(secondSni);
            list.WriteByte(0x00);
            WriteUInt16BE(list, (ushort)host2Bytes.Length);
            list.Write(host2Bytes);
        }

        var listBytes = list.ToArray();
        WriteUInt16BE(extStream, 0x0000);
        WriteUInt16BE(extStream, (ushort)(listBytes.Length + 2));
        WriteUInt16BE(extStream, (ushort)listBytes.Length);
        extStream.Write(listBytes);
    }

    private static void WriteTlsRecord(MemoryStream ms, ReadOnlySpan<byte> payload)
    {
        ms.WriteByte(0x16); // Handshake
        ms.WriteByte(0x03);
        ms.WriteByte(0x01);
        ms.WriteByte((byte)((payload.Length >> 8) & 0xFF));
        ms.WriteByte((byte)(payload.Length & 0xFF));
        ms.Write(payload);
    }

    private static void WriteUInt16BE(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xFF));
    }

    /// <summary>
    /// Compresses a payload using gzip, brotli, or deflate.
    /// </summary>
    public static byte[] Compress(byte[] raw, string encoding)
    {
        using var output = new MemoryStream();
        using (Stream compressor = encoding.ToLowerInvariant() switch
        {
            "gzip" => new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true),
            "br" => new BrotliStream(output, CompressionLevel.Optimal, leaveOpen: true),
            "deflate" => new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true),
            _ => throw new ArgumentOutOfRangeException(nameof(encoding))
        })
        {
            compressor.Write(raw, 0, raw.Length);
        }
        return output.ToArray();
    }

    /// <summary>
    /// Builds a real highly compressible payload (e.g., 50 MB of repeated HTML/zeros) that compresses to ~10-50 KB.
    /// </summary>
    public static byte[] BuildCompressionBomb(int expandedSizeBytes, string encoding)
    {
        var raw = new byte[expandedSizeBytes];
        var pattern = Encoding.ASCII.GetBytes("<div>00000000000000000000000000000000</div>");
        for (int offset = 0; offset < raw.Length; offset += pattern.Length)
        {
            int count = Math.Min(pattern.Length, raw.Length - offset);
            Buffer.BlockCopy(pattern, 0, raw, offset, count);
        }
        return Compress(raw, encoding);
    }
}

/// <summary>
/// Ephemeral local loopback HTTPS/HTTP/Raw-TCP upstream server for live proxy testing.
/// </summary>
internal sealed class LoopbackUpstreamServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2? _serverCert;
    private readonly Func<Stream, CancellationToken, Task> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    public int Port { get; }
    public bool IsIpv6 { get; }
    public int AcceptedConnections => _acceptedConnections;
    private int _acceptedConnections;

    private LoopbackUpstreamServer(
        TcpListener listener,
        bool isIpv6,
        X509Certificate2? serverCert,
        Func<Stream, CancellationToken, Task> handler)
    {
        _listener = listener;
        IsIpv6 = isIpv6;
        _serverCert = serverCert;
        _handler = handler;
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public static LoopbackUpstreamServer StartHttp(
        Func<Stream, CancellationToken, Task> handler,
        bool ipv6 = false)
    {
        var ip = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        var listener = new TcpListener(ip, 0);
        listener.Start();
        return new LoopbackUpstreamServer(listener, ipv6, null, handler);
    }

    public static LoopbackUpstreamServer StartHttps(
        CertificateAuthority ca,
        string hostname,
        Func<Stream, CancellationToken, Task> handler,
        bool ipv6 = false)
    {
        var cert = ca.ForgeServerCertificate(hostname);
        var ip = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        var listener = new TcpListener(ip, 0);
        listener.Start();
        return new LoopbackUpstreamServer(listener, ipv6, cert, handler);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token);
            }
            catch
            {
                break;
            }

            Interlocked.Increment(ref _acceptedConnections);
            _ = Task.Run(async () =>
            {
                using (client)
                {
                    client.NoDelay = true;
                    try
                    {
                        Stream stream = client.GetStream();
                        if (_serverCert != null)
                        {
                            var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificate = _serverCert,
                                ClientCertificateRequired = false,
                                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                            }, _cts.Token);
                            stream = ssl;
                        }

                        await _handler(stream, _cts.Token);
                    }
                    catch
                    {
                        // Connection aborted by client/proxy
                    }
                }
            }, _cts.Token);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        _serverCert?.Dispose();
        _cts.Dispose();
    }
}

/// <summary>
/// Thread-safe telemetry collector that persists Lab06-MitmProxy-Speed-And-RedTeam-Scorecard.json
/// strictly from real runtime measurements (zero fabricated numbers).
/// </summary>
internal static class Lab06ScorecardCollector
{
    private static readonly ConcurrentDictionary<string, double> Metrics = new();
    private static readonly ConcurrentDictionary<string, bool> RedTeamVectors = new();

    public static void RecordMetric(string key, double value) => Metrics[key] = value;

    public static void RecordVectorResult(string vectorId, bool blockedAsExpected)
        => RedTeamVectors[vectorId] = blockedAsExpected;

    public static void FlushJson(string? outputPath = null)
    {
        var path = outputPath ?? Path.Combine(
            AppContext.BaseDirectory,
            "Lab06-MitmProxy-Speed-And-RedTeam-Scorecard.json");

        int totalVectors = RedTeamVectors.Count;
        int blockedVectors = RedTeamVectors.Values.Count(v => v);
        var payload = new
        {
            lab = "Lab06_LiveMitmProxyTlsAndSmuggling",
            generatedAtUtc = DateTime.UtcNow.ToString("O"),
            metrics = Metrics.OrderBy(k => k.Key).ToDictionary(k => k.Key, k => Math.Round(k.Value, 4)),
            redTeamVectorSummary = new
            {
                totalVectorsTested = totalVectors,
                vectorsBlockedOrPassed = blockedVectors,
                blockRatePercent = totalVectors == 0 ? 0.0 : Math.Round(100.0 * blockedVectors / totalVectors, 2)
            },
            redTeamVectors = RedTeamVectors.OrderBy(k => k.Key).ToDictionary(k => k.Key, k => k.Value)
        };

        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(path, json, Encoding.UTF8);
    }
}
