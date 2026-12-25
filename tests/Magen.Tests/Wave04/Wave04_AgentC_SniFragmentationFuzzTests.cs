using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Magen.Inspect.MitmProxy;
using Xunit;

namespace Magen.Tests.Wave04;

/// <summary>
/// Wave 04 (SCR-20261221-04) — Agent C verification suite:
/// HIGH-12 (Multi-record TLS ClientHello fragmentation including 1-3 byte handshake header splits,
///          SNI extraction accuracy, ECH detection across fragments, duplicate/malformed SNI rejection,
///          bounded record DoS cap, and raw wire-byte preservation).
/// </summary>
public sealed class Wave04_AgentC_SniFragmentationFuzzTests
{
    private static byte[] BuildClientHelloHandshakePayload(
        string? sni,
        bool includeEch = false,
        string? duplicateSni = null,
        int paddingExtensionBytes = 0)
    {
        using var body = new MemoryStream();
        // Legacy version TLS 1.2 (0x0303)
        body.Write(new byte[] { 0x03, 0x03 });
        // 32-byte Random
        body.Write(new byte[32]);
        // Session ID length = 0
        body.WriteByte(0x00);
        // Cipher Suites (2 bytes length + 1 cipher)
        body.Write(new byte[] { 0x00, 0x02, 0x13, 0x01 });
        // Compression methods (1 byte length + null)
        body.Write(new byte[] { 0x01, 0x00 });

        using var exts = new MemoryStream();
        if (sni is not null)
        {
            WriteSniExtension(exts, sni);
        }
        if (duplicateSni is not null)
        {
            WriteSniExtension(exts, duplicateSni);
        }
        if (includeEch)
        {
            // ECH extension type 0xFE0D with 4 dummy bytes
            exts.Write(new byte[] { 0xFE, 0x0D, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04 });
        }
        if (paddingExtensionBytes > 0)
        {
            // Padding extension 0x0015
            Span<byte> hdr = stackalloc byte[4];
            BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], 0x0015);
            BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], (ushort)paddingExtensionBytes);
            exts.Write(hdr);
            exts.Write(new byte[paddingExtensionBytes]);
        }

        var extBytes = exts.ToArray();
        Span<byte> extLen = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(extLen, (ushort)extBytes.Length);
        body.Write(extLen);
        body.Write(extBytes);

        var bodyBytes = body.ToArray();
        var hs = new byte[4 + bodyBytes.Length];
        hs[0] = 0x01; // HandshakeType.ClientHello
        hs[1] = (byte)((bodyBytes.Length >> 16) & 0xFF);
        hs[2] = (byte)((bodyBytes.Length >> 8) & 0xFF);
        hs[3] = (byte)(bodyBytes.Length & 0xFF);
        Buffer.BlockCopy(bodyBytes, 0, hs, 4, bodyBytes.Length);
        return hs;
    }

    private static void WriteSniExtension(MemoryStream exts, string host)
    {
        var hostBytes = Encoding.ASCII.GetBytes(host);
        int listLen = 1 + 2 + hostBytes.Length;
        int extDataLen = 2 + listLen;

        Span<byte> hdr = stackalloc byte[9];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], 0x0000); // SNI ext type
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], (ushort)extDataLen);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], (ushort)listLen);
        hdr[6] = 0x00; // host_name
        BinaryPrimitives.WriteUInt16BigEndian(hdr[7..9], (ushort)hostBytes.Length);
        exts.Write(hdr);
        exts.Write(hostBytes);
    }

    private static byte[] FragmentIntoTlsRecords(byte[] handshakePayload, params int[] chunkSizes)
    {
        using var wire = new MemoryStream();
        int offset = 0;
        int sizeIdx = 0;
        while (offset < handshakePayload.Length)
        {
            int chunkSize = chunkSizes[Math.Min(sizeIdx, chunkSizes.Length - 1)];
            sizeIdx++;
            int take = Math.Min(chunkSize, handshakePayload.Length - offset);
            wire.WriteByte(0x16); // ContentType.Handshake
            wire.WriteByte(0x03);
            wire.WriteByte(0x01); // TLS 1.0 record version
            wire.WriteByte((byte)((take >> 8) & 0xFF));
            wire.WriteByte((byte)(take & 0xFF));
            wire.Write(handshakePayload, offset, take);
            offset += take;
        }
        return wire.ToArray();
    }

    private sealed class TrickleReadStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _maxBytesPerRead;
        private int _pos;

        public TrickleReadStream(byte[] data, int maxBytesPerRead)
        {
            _data = data;
            _maxBytesPerRead = Math.Max(1, maxBytesPerRead);
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _data.Length;
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= _data.Length) return 0;
            int n = Math.Min(Math.Min(count, _maxBytesPerRead), _data.Length - _pos);
            Buffer.BlockCopy(_data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_pos >= _data.Length) return ValueTask.FromResult(0);
            int n = Math.Min(Math.Min(buffer.Length, _maxBytesPerRead), _data.Length - _pos);
            _data.AsSpan(_pos, n).CopyTo(buffer.Span);
            _pos += n;
            return ValueTask.FromResult(n);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData("example.com", 1)]
    [InlineData("example.com", 2)]
    [InlineData("example.com", 3)]
    [InlineData("example.com", 4)]
    [InlineData("example.com", 5)]
    [InlineData("example.com", 7)]
    [InlineData("example.com", 16)]
    [InlineData("example.com", 32)]
    [InlineData("example.com", 512)]
    [InlineData("sub.domain.blocked-site.org", 1)]
    [InlineData("sub.domain.blocked-site.org", 2)]
    [InlineData("sub.domain.blocked-site.org", 3)]
    [InlineData("sub.domain.blocked-site.org", 11)]
    [InlineData("api.v2.service.co.il", 3)]
    [InlineData("a.b.c.d.e.f.example.net", 5)]
    public async Task High12_FragmentedClientHello_ExtractsExactSniAndPreservesRawWireBytes(
        string expectedSni, int recordPayloadSize)
    {
        var hs = BuildClientHelloHandshakePayload(expectedSni);
        // For tiny chunkSize (1-3), split the first 4-byte handshake header into 1-3B records,
        // then use larger chunks so total record count stays within MaxFragmentedHandshakeRecords (64).
        int[] pattern = recordPayloadSize <= 3
            ? new[] { recordPayloadSize, recordPayloadSize, recordPayloadSize, recordPayloadSize, 16 }
            : new[] { recordPayloadSize };
        var wire = FragmentIntoTlsRecords(hs, pattern);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 3);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            Assert.Equal(wire.Length, len);
            Assert.True(wire.AsSpan().SequenceEqual(buf.AsSpan(0, len)));

            var ok = SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out var sni, out var malformed, out var hasEch);
            Assert.True(ok);
            Assert.False(malformed);
            Assert.False(hasEch);
            Assert.Equal(expectedSni, sni);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Theory]
    [InlineData(1, 1, 1, 1, 64)]
    [InlineData(1, 2, 1, 64, 64)]
    [InlineData(2, 2, 64, 64, 64)]
    [InlineData(3, 1, 64, 64, 64)]
    [InlineData(1, 3, 10, 10, 64)]
    [InlineData(2, 1, 1, 5, 64)]
    public async Task High12_AsymmetricHeaderSplits_ExtractSniAcrossRecordBoundaries(
        int r1, int r2, int r3, int r4, int rest)
    {
        const string host = "split-header.example.org";
        var hs = BuildClientHelloHandshakePayload(host);
        var wire = FragmentIntoTlsRecords(hs, r1, r2, r3, r4, rest);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 2);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            Assert.Equal(wire.Length, len);
            Assert.True(SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out var sni, out var malformed, out var hasEch));
            Assert.False(malformed);
            Assert.False(hasEch);
            Assert.Equal(host, sni);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(16)]
    public async Task High12_FragmentedClientHelloWithEch_DetectsEchFailClosed(int headerSplitSize)
    {
        var hs = BuildClientHelloHandshakePayload("ech-target.example.com", includeEch: true);
        var wire = FragmentIntoTlsRecords(hs, headerSplitSize, headerSplitSize, headerSplitSize, 32);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 4);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            var ok = SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out _, out _, out var hasEch);
            Assert.True(hasEch);
            _ = ok;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(24)]
    public async Task High12_FragmentedClientHelloWithDuplicateSni_RejectedAsMalformed(int headerSplitSize)
    {
        var hs = BuildClientHelloHandshakePayload("legit.example.com", duplicateSni: "evil.example.com");
        var wire = FragmentIntoTlsRecords(hs, headerSplitSize, headerSplitSize, headerSplitSize, 32);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 5);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            var ok = SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out _, out var malformed, out _);
            Assert.False(ok);
            Assert.True(malformed);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Fact]
    public async Task High12_PostQuantumLargeClientHello_SplitAcrossMultipleRecords_ExtractsSni()
    {
        // Simulate ML-KEM / PQ TLS 1.3 ClientHello > 2 KB split across 4 records
        var hs = BuildClientHelloHandshakePayload("pq-tls13.example.com", paddingExtensionBytes: 2400);
        var wire = FragmentIntoTlsRecords(hs, 2, 2, 1024, 1024, 1024);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 256);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            Assert.Equal(wire.Length, len);
            Assert.True(SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out var sni, out var malformed, out var hasEch));
            Assert.False(malformed);
            Assert.False(hasEch);
            Assert.Equal("pq-tls13.example.com", sni);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Fact]
    public async Task High12_ExcessiveTinyRecordsDos_StopsCleanlyAtRecordCap()
    {
        // Build 120 1-byte records (exceeds MaxFragmentedHandshakeRecords = 64)
        var hs = BuildClientHelloHandshakePayload("dos.example.com", paddingExtensionBytes: 200);
        var wire = FragmentIntoTlsRecords(hs, 1);

        using var stream = new TrickleReadStream(wire, maxBytesPerRead: 64);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            // Must stop bounded well below full 120+ records (64 records * 6 bytes = 384 bytes)
            Assert.Equal(SniExtractor.MaxFragmentedHandshakeRecords * 6, len);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Fact]
    public async Task High12_PlainHttpBytes_ReturnImmediatelyWithoutWaitingForTls()
    {
        var http = Encoding.ASCII.GetBytes("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n");
        using var stream = new MemoryStream(http);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            Assert.Equal(http.Length, len);
            Assert.True(http.AsSpan().SequenceEqual(buf.AsSpan(0, len)));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(8)]
    public async Task High12_PrematureEofMidTlsRecord_ReturnsGracefullyWithoutThrowing(int truncateLen)
    {
        var hs = BuildClientHelloHandshakePayload("truncated.example.com");
        var wire = FragmentIntoTlsRecords(hs, 2, 2, 32);
        var truncated = wire[..Math.Min(truncateLen, wire.Length)];

        using var stream = new MemoryStream(truncated);
        var (buf, len) = await SniExtractor.PeekClientHelloFromStreamAsync(stream, CancellationToken.None);
        try
        {
            Assert.Equal(truncated.Length, len);
            Assert.False(SniExtractor.TryExtractSniStrict(buf.AsSpan(0, len), out _, out _, out _));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }
}
