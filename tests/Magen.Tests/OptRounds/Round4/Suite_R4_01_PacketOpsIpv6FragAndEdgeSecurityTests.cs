using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Magen.Interception.Native;
using Xunit;

namespace Magen.Tests.OptRounds.Round4.Suite_R4_01_PacketOpsIpv6FragAndEdgeSecurity;

public sealed class Suite_R4_01_PacketOpsIpv6FragAndEdgeSecurityTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r4_01_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try { File.AppendAllText(TelemetryPath, $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n"); }
        catch { }
    }

    private static byte[] BuildIpv6WithExtHeaders(int extCount, byte finalProto, bool nonFirstFrag)
    {
        int extBytes = extCount * 8;
        int l4Bytes = finalProto == 6 ? 20 : 8;
        int payloadLen = extBytes + l4Bytes;
        byte[] pkt = new byte[40 + payloadLen];
        pkt[0] = 0x60; // IPv6
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), (ushort)payloadLen);
        pkt[6] = extCount > 0 ? (byte)0 : finalProto; // NextHeader = HopByHop(0) or L4
        pkt[7] = 64;

        int off = 40;
        for (int e = 0; e < extCount; e++)
        {
            bool last = e == extCount - 1;
            byte next = last ? finalProto : (e % 3 == 0 ? (byte)43 : (e % 3 == 1 ? (byte)60 : (byte)44));
            if (e > 0 && ((e - 1) % 3 == 2))
            {
                // Previous header set NextHeader=44 (Fragment)
                pkt[off] = next;
                ushort fragOffFlags = nonFirstFrag ? (ushort)0x0008 : (ushort)0x0001;
                BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(off + 2, 2), fragOffFlags);
            }
            else
            {
                pkt[off] = next;
                pkt[off + 1] = 0; // (0+1)*8 = 8 bytes
            }
            off += 8;
        }
        return pkt;
    }

    public static IEnumerable<object[]> Ipv6ChainCases()
    {
        for (int ext = 0; ext <= 20; ext++)
        {
            yield return new object[] { ext, (byte)6, false };
            yield return new object[] { ext, (byte)17, false };
            if (ext >= 4 && ext <= 15)
                yield return new object[] { ext, (byte)6, true };
        }
    }

    [Theory]
    [MemberData(nameof(Ipv6ChainCases))]
    public void R4_01_Ipv6ExtensionHeaderChains_BoundedAndFragmentSafe(int extCount, byte finalProto, bool nonFirstFrag)
    {
        byte[] pkt = BuildIpv6WithExtHeaders(extCount, finalProto, nonFirstFrag);
        bool ok = PacketOps.TryGetIpv6Transport(pkt, out byte proto, out int offset);

        if (extCount > 16 || nonFirstFrag)
        {
            Assert.False(ok, $"Expected fail-closed for extCount={extCount}, nonFirstFrag={nonFirstFrag}");
        }
        else
        {
            Assert.True(ok, $"Expected valid IPv6 transport for extCount={extCount}, proto={finalProto}");
            Assert.Equal(finalProto, proto);
            Assert.Equal(40 + extCount * 8, offset);
        }
    }

    public static IEnumerable<object[]> Ipv4FragmentAndPaddingCases()
    {
        for (int i = 0; i < 150; i++)
        {
            int udpPayload = 1 + (i % 75);
            int trailingPad = i % 16;
            bool mf = (i % 7) == 0;
            bool nonZeroOffset = (i % 11) == 0;
            yield return new object[] { i, udpPayload, trailingPad, mf, nonZeroOffset };
        }
    }

    [Theory]
    [MemberData(nameof(Ipv4FragmentAndPaddingCases))]
    public void R4_01_Ipv4FragmentsAndUdpTrailingPadding_SafeChecksumAndNatGuard(
        int idx, int udpPayload, int trailingPad, bool mf, bool nonZeroOffset)
    {
        int udpLen = 8 + udpPayload;
        int totalLen = 20 + udpLen + trailingPad;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);
        ushort frag = (ushort)((mf ? 0x2000 : 0) | (nonZeroOffset ? 0x0010 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), frag);
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(12, 4), 0x0A000001U);
        BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(16, 4), 0x08080808U);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), (ushort)(50000 + idx));
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), 53);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(24, 2), (ushort)udpLen);
        for (int b = 0; b < udpPayload; b++)
            pkt[28 + b] = (byte)((b * 29 + idx) & 0xFF);
        for (int p = 0; p < trailingPad; p++)
            pkt[28 + udpPayload + p] = 0xAA; // non-zero trailing IP padding

        PacketOps.RecalculateChecksums(pkt, 20);

        if (nonZeroOffset)
        {
            Assert.True(PacketOps.IsIpv4NonFirstFragment(pkt));
            Assert.False(PacketOps.ApplyOutboundNat(pkt, 8053));
        }
        else if (mf)
        {
            Assert.False(PacketOps.ApplyOutboundNat(pkt, 8053));
            Assert.True(PacketOps.IsTransportChecksumValid(pkt));
        }
        else
        {
            Assert.True(PacketOps.IsTransportChecksumValid(pkt));
            Assert.True(PacketOps.ApplyOutboundNat(pkt, 8053));
            Assert.True(PacketOps.IsTransportChecksumValid(pkt));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(16)]
    public void R4_01_Benchmark_Ipv6ExtTraversal_ZeroAlloc(int extCount)
    {
        byte[] pkt = BuildIpv6WithExtHeaders(extCount, 6, false);
        for (int w = 0; w < 200; w++) PacketOps.TryGetIpv6Transport(pkt, out _, out _);

        int iters = 50_000;
        double nsPerOp = double.MaxValue;
        double bPerOp = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int okCount = 0;
            for (int i = 0; i < iters; i++)
                if (PacketOps.TryGetIpv6Transport(pkt, out _, out _)) okCount++;
            long t1 = Stopwatch.GetTimestamp();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            Assert.Equal(iters, okCount);
            double trialNs = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e9 / iters;
            double trialBPerOp = Math.Max(0L, a1 - a0) / (double)iters;
            if (trialNs < nsPerOp) nsPerOp = trialNs;
            if (trialBPerOp < bPerOp) bPerOp = trialBPerOp;
            if (bPerOp == 0.0) break;
        }

        RecordTelemetry($"R4_01_Ipv6Ext_{extCount}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R4_01_Ipv6Ext_{extCount}", "alloc_b_per_op", bPerOp, "B/op");
        Assert.True(bPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bPerOp:F3} B/op");
    }
}
