using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Magen.FastPath;
using Magen.Interception;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round3.Suite_R3_05_PerceptualHashIndexPacketOpsAndE2EL1L2Perf;

public sealed class Suite_R3_05_PerceptualHashIndexPacketOpsAndE2EL1L2PerfTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r3_05_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try
        {
            string line = $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n";
            File.AppendAllText(TelemetryPath, line);
        }
        catch { }
    }

    private static byte[] BuildIpv4TcpPacket(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, int payloadLen)
    {
        int totalLen = 20 + 20 + payloadLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45; // IPv4, IHL=5 (20B)
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = 64;   // TTL
        pkt[9] = 6;    // TCP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIp);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIp);

        // TCP header at offset 20
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        pkt[32] = 0x50; // Data offset = 5 (20B)
        pkt[33] = 0x18; // PSH+ACK
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(34, 2), 65535);

        for (int i = 0; i < payloadLen; i++)
            pkt[40 + i] = (byte)((i * 31 + 7) & 0xFF);

        PacketOps.RecalculateChecksums(pkt, 20);
        return pkt;
    }

    private static byte[] BuildIpv4UdpPacket(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, int payloadLen)
    {
        int udpLen = 8 + payloadLen;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), srcIp);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), dstIp);

        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)udpLen);

        for (int i = 0; i < payloadLen; i++)
            pkt[28 + i] = (byte)((i * 19 + 13) & 0xFF);

        PacketOps.RecalculateChecksums(pkt, 20);
        return pkt;
    }

    public static IEnumerable<object[]> HammingDistanceCases()
    {
        for (int i = 0; i < 80; i++)
        {
            int dist = i % 5; // 0..4
            bool usePhash = (i & 1) == 0;
            yield return new object[] { i, dist, usePhash };
        }
    }

    [Theory]
    [MemberData(nameof(HammingDistanceCases))]
    public void R3_05_PerceptualHashIndex_HammingDistanceAndHashSpaceIsolation(int idx, int hammingDist, bool usePhash)
    {
        using var index = new PerceptualHashIndex();
        ulong baseHash = 0xA5A55A5AF0F00F0FUL ^ ((ulong)(idx + 1) * 0x9E3779B97F4A7C15UL);
        ulong probeHash = baseHash;
        for (int b = 0; b < hammingDist; b++)
            probeHash ^= (1UL << (b * 11 + 3));

        if (usePhash)
            index.IndexPHash(baseHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        else
            index.Index(baseHash, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));

        bool foundSameSpace = usePhash
            ? index.TryFindNearMatchPHash(probeHash, 50, 4, out var verdict, out int actualDist)
            : index.TryFindNearMatch(probeHash, 50, 4, out verdict, out actualDist);

        Assert.True(foundSameSpace, $"Expected near match at Hamming={hammingDist}");
        Assert.Equal(ActionDirective.BlockConnection, verdict);
        Assert.Equal(hammingDist, actualDist);

        // Opposite hash space must NOT match (strict DHash vs PHash isolation)
        bool foundOtherSpace = usePhash
            ? index.TryFindNearMatch(probeHash, 50, 4, out _, out _)
            : index.TryFindNearMatchPHash(probeHash, 50, 4, out _, out _);
        Assert.False(foundOtherSpace, "DHash and PHash spaces must remain strictly isolated");
    }

    public static IEnumerable<object[]> PacketSizeCases()
    {
        for (int sz = 1; sz <= 115; sz++)
            yield return new object[] { sz, (sz & 1) == 0 };
    }

    [Theory]
    [MemberData(nameof(PacketSizeCases))]
    public void R3_05_PacketOps_ChecksumRoundtripCorruptionAndNatReversal(int payloadLen, bool isTcp)
    {
        uint srcIp = 0xC0A8010AU; // 192.168.1.10
        uint dstIp = 0x5DB8D822U; // 93.184.216.34
        ushort srcPort = (ushort)(40000 + payloadLen);
        ushort dstPort = 443;

        byte[] pkt = isTcp
            ? BuildIpv4TcpPacket(srcIp, dstIp, srcPort, dstPort, payloadLen)
            : BuildIpv4UdpPacket(srcIp, dstIp, srcPort, dstPort, payloadLen);

        Assert.True(PacketOps.IsIpv4WithTransport(pkt));
        Assert.False(PacketOps.IsIpv4NonFirstFragment(pkt));
        Assert.True(PacketOps.IsTransportChecksumValid(pkt), $"Checksum should be valid for len={payloadLen}, tcp={isTcp}");

        // Flip 1 bit in payload -> checksum MUST fail
        int flipPos = (isTcp ? 40 : 28) + (payloadLen / 2);
        pkt[flipPos] ^= 0x01;
        Assert.False(PacketOps.IsTransportChecksumValid(pkt), $"Corrupted payload must fail checksum for len={payloadLen}");
        pkt[flipPos] ^= 0x01;
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));

        if (isTcp)
        {
            Assert.True(PacketOps.ApplyOutboundNat(pkt, 8443));
            Assert.True(PacketOps.IsTransportChecksumValid(pkt));
            Assert.True(PacketOps.ApplyInboundReverseNat(pkt, dstIp, dstPort));
            Assert.True(PacketOps.IsTransportChecksumValid(pkt));
        }
    }

    [Theory]
    [InlineData(64)]
    [InlineData(256)]
    [InlineData(512)]
    [InlineData(1024)]
    [InlineData(1400)]
    public void R3_05_Benchmark_PacketOps_NatAndChecksum_ZeroAlloc(int payloadLen)
    {
        byte[] pkt = BuildIpv4TcpPacket(0xC0A8010AU, 0x5DB8D822U, 51234, 443, payloadLen);
        for (int w = 0; w < 200; w++)
        {
            PacketOps.ApplyOutboundNat(pkt, 8443);
            PacketOps.ApplyInboundReverseNat(pkt, 0x5DB8D822U, 443);
        }

        int iters = 20_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        for (int i = 0; i < iters; i++)
        {
            PacketOps.ApplyOutboundNat(pkt, 8443);
            PacketOps.ApplyInboundReverseNat(pkt, 0x5DB8D822U, 443);
        }
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_05_PacketNat_{payloadLen}B", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_05_PacketNat_{payloadLen}B", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.True(PacketOps.IsTransportChecksumValid(pkt));
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }

    [Theory]
    [InlineData(100)]
    [InlineData(500)]
    [InlineData(1000)]
    [InlineData(2500)]
    [InlineData(5000)]
    public void R3_05_Benchmark_PerceptualHashIndex_NearMatch_ZeroAlloc(int entries)
    {
        using var index = new PerceptualHashIndex();
        ulong target = 0xDEADBEEFCAFEBABEUL;
        index.IndexPHash(target, ActionDirective.BlockConnection, 50, TimeSpan.FromMinutes(10));
        for (int i = 1; i < entries; i++)
            index.IndexPHash((ulong)i * 0x9E3779B97F4A7C15UL, ActionDirective.Allow, 50, TimeSpan.FromMinutes(10));

        ulong probe = target ^ 0x0001000000100000UL; // Hamming=2
        for (int w = 0; w < 200; w++)
            index.TryFindNearMatchPHash(probe, 50, 4, out _, out _);

        int iters = 20_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        int hits = 0;
        for (int i = 0; i < iters; i++)
        {
            if (index.TryFindNearMatchPHash(probe, 50, 4, out _, out _))
                hits++;
        }
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_05_PHashIndex_{entries}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_05_PHashIndex_{entries}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.Equal(iters, hits);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void R3_05_Benchmark_Http11AndBloom_CombinedL1L2_ZeroAlloc(int seed)
    {
        byte[] headers = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nX-Seed: {seed}\r\n\r\n");
        var bloom = new BloomFilter(4096);
        bloom.Add($"cdn{seed}.example.org.");
        string query = $"cdn{seed}.example.org";

        for (int w = 0; w < 200; w++)
        {
            _ = Http11.IsHtmlResponse(headers);
            _ = Http11.IsChunked(headers);
            _ = bloom.MayContain(query.AsSpan());
        }

        int iters = 50_000;
        long a0 = GC.GetAllocatedBytesForCurrentThread();
        long t0 = Stopwatch.GetTimestamp();
        int hits = 0;
        for (int i = 0; i < iters; i++)
        {
            if (Http11.IsHtmlResponse(headers) && Http11.IsChunked(headers) && bloom.MayContain(query.AsSpan()))
                hits++;
        }
        long t1 = Stopwatch.GetTimestamp(); double elapsedSec = (t1 - t0) / (double)Stopwatch.Frequency;
        long a1 = GC.GetAllocatedBytesForCurrentThread();

        double nsPerOp = (elapsedSec * 1_000_000_000.0) / iters;
        double bytesPerOp = (double)(a1 - a0) / iters;
        RecordTelemetry($"R3_05_L1L2Combo_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R3_05_L1L2Combo_{seed}", "alloc_b_per_op", bytesPerOp, "B/op");
        Assert.Equal(iters, hits);
        Assert.True(bytesPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bytesPerOp:F3} B/op");
    }
}
